// simple-vc: the voice chat app. One small window, Dear ImGui on GLFW and
// OpenGL 3.
//
//   simple-vc [--config-dir DIR] [--null-audio]
//
// Options for tests (scripted runs without a person at the keyboard):
//   --connect HOST:PORT   fill in the server and connect at start
//   --name NAME           the name to enroll with
//   --password-file FILE  the password to enroll with (first line)
//   --room N              move to room N (0-based) once connected
//   --screenshot FILE     write the window contents to FILE (PPM image) ...
//   --screenshot-at S     ... S seconds after start (default 3)
//   --quit-after S        close the app after S seconds
//   --verbose             log focus changes and how many frames were drawn
//                         every 10 s (to check that the app really sleeps)
//
// Drawing is event-driven (brief 3.5): the loop sleeps in glfwWaitEvents and
// draws only when there was input or the network thread reported a change
// (glfwPostEmptyEvent). While connected and the window has focus, it also
// looks at the input level 20 times a second and draws when the meter would
// move by a step (1 dB). Minimised or behind a game, it draws only when
// something changes.

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

// We make the few GL calls ourselves (see Gl below): no system GL header.
// (CMake sets GLFW_INCLUDE_NONE for everything that uses the imgui target.)
#ifndef GLFW_INCLUDE_NONE
#  define GLFW_INCLUDE_NONE
#endif
#include <GLFW/glfw3.h>
#include <imgui.h>
#include <imgui_impl_glfw.h>
#include <imgui_impl_opengl3.h>
#include <sodium.h>

#include "app/client.hpp"
#include "app/files.hpp"
#include "ui/fonts.hpp"
#include "ui/screens.hpp"

namespace {

using Clock = std::chrono::steady_clock;

// The few OpenGL calls made here, loaded through GLFW, so the program needs
// no OpenGL library at link time (ImGui's backend loads its own the same way).
#ifdef _WIN32
#  define SVC_GLAPI __stdcall
#else
#  define SVC_GLAPI
#endif
struct Gl {
    void(SVC_GLAPI* Viewport)(int, int, int, int) = nullptr;
    void(SVC_GLAPI* ClearColor)(float, float, float, float) = nullptr;
    void(SVC_GLAPI* Clear)(unsigned) = nullptr;
    void(SVC_GLAPI* PixelStorei)(unsigned, int) = nullptr;
    void(SVC_GLAPI* ReadPixels)(int, int, int, int, unsigned, unsigned, void*) = nullptr;

    bool load() {
        Viewport = reinterpret_cast<decltype(Viewport)>(glfwGetProcAddress("glViewport"));
        ClearColor = reinterpret_cast<decltype(ClearColor)>(glfwGetProcAddress("glClearColor"));
        Clear = reinterpret_cast<decltype(Clear)>(glfwGetProcAddress("glClear"));
        PixelStorei = reinterpret_cast<decltype(PixelStorei)>(glfwGetProcAddress("glPixelStorei"));
        ReadPixels = reinterpret_cast<decltype(ReadPixels)>(glfwGetProcAddress("glReadPixels"));
        return Viewport && ClearColor && Clear && PixelStorei && ReadPixels;
    }
};
constexpr unsigned gl_color_buffer_bit = 0x4000;
constexpr unsigned gl_pack_alignment = 0x0D05;
constexpr unsigned gl_rgb = 0x1907;
constexpr unsigned gl_unsigned_byte = 0x1401;

struct Options {
    std::filesystem::path config_dir;
    bool null_audio = false;
    std::optional<std::string> connect;
    std::string name;
    std::optional<std::string> password_file;
    std::optional<int> room;
    std::optional<std::string> screenshot;
    double screenshot_at = 3.0;
    std::optional<double> quit_after;
    bool verbose = false;
};

bool parse_args(int argc, char** argv, Options& o) {
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto value = [&]() -> const char* { return i + 1 < argc ? argv[++i] : nullptr; };
        auto number = [&](double& out) {
            const char* v = value();
            if (!v) return false;
            auto [p, ec] = std::from_chars(v, v + std::strlen(v), out);
            return ec == std::errc() && *p == '\0';
        };
        const char* v = nullptr;
        double d = 0;
        if (a == "--config-dir" && (v = value())) o.config_dir = v;
        else if (a == "--null-audio") o.null_audio = true;
        else if (a == "--connect" && (v = value())) o.connect = v;
        else if (a == "--name" && (v = value())) o.name = v;
        else if (a == "--password-file" && (v = value())) o.password_file = v;
        else if (a == "--room" && number(d)) o.room = static_cast<int>(d);
        else if (a == "--screenshot" && (v = value())) o.screenshot = v;
        else if (a == "--screenshot-at" && number(d)) o.screenshot_at = d;
        else if (a == "--quit-after" && number(d)) o.quit_after = d;
        else if (a == "--verbose") o.verbose = true;
        else {
            std::fprintf(stderr, "simple-vc: unknown or incomplete option %s\n", a.c_str());
            return false;
        }
    }
    return true;
}

// Writes the framebuffer as a binary PPM (no image library needed).
bool save_screenshot(const Gl& gl, const std::string& path, int w, int h) {
    std::vector<unsigned char> px(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 3);
    gl.PixelStorei(gl_pack_alignment, 1);
    gl.ReadPixels(0, 0, w, h, gl_rgb, gl_unsigned_byte, px.data());
    std::ofstream f(path, std::ios::binary);
    f << "P6\n" << w << " " << h << "\n255\n";
    for (int y = h - 1; y >= 0; y--) {   // OpenGL rows go bottom-up
        f.write(reinterpret_cast<const char*>(px.data() + static_cast<std::size_t>(y) * w * 3), w * 3);
    }
    return static_cast<bool>(f);
}

// Any input in the window sets this, so a few frames get drawn after it
// (ImGui needs them for hover and click states). These callbacks are
// installed before ImGui's backend, which calls them in turn.
bool g_input = true;
void on_key(GLFWwindow*, int, int, int, int) { g_input = true; }
void on_char(GLFWwindow*, unsigned) { g_input = true; }
void on_button(GLFWwindow*, int, int, int) { g_input = true; }
void on_cursor(GLFWwindow*, double, double) { g_input = true; }
void on_scroll(GLFWwindow*, double, double) { g_input = true; }
bool g_verbose = false;
void on_focus(GLFWwindow*, int focused) {
    g_input = true;
    if (g_verbose) std::fprintf(stderr, "simple-vc: focus %s\n", focused ? "gained" : "lost");
}
void on_enter(GLFWwindow*, int) { g_input = true; }
void on_size(GLFWwindow*, int, int) { g_input = true; }
void on_refresh(GLFWwindow*) { g_input = true; }

}   // namespace

// Debug builds with AddressSanitizer: a few allocations inside the system's
// OpenGL driver (EGL) and the GTK modules that libdecor loads for window
// decorations on Wayland are never freed. They are not ours and cannot be
// fixed here, so LeakSanitizer is told to skip exactly those.
#if defined(__SANITIZE_ADDRESS__)
extern "C" const char* __lsan_default_suppressions() {
    return "leak:_glfwInitEGL\n"
           "leak:gtk_module_init\n";
}
#endif

int main(int argc, char** argv) {
    Options opt;
    if (!parse_args(argc, argv, opt)) return 2;
    if (sodium_init() < 0) {
        std::fprintf(stderr, "simple-vc: libsodium cannot start\n");
        return 1;
    }
    if (opt.config_dir.empty()) opt.config_dir = app::default_config_dir();
    g_verbose = opt.verbose;

    if (!glfwInit()) {
        std::fprintf(stderr, "simple-vc: cannot start GLFW (no display?)\n");
        return 1;
    }
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);
    glfwWindowHint(GLFW_SCALE_TO_MONITOR, GLFW_TRUE);
    GLFWwindow* window = glfwCreateWindow(440, 620, "simple-vc", nullptr, nullptr);
    if (!window) {
        std::fprintf(stderr, "simple-vc: cannot open a window with OpenGL 3\n");
        glfwTerminate();
        return 1;
    }
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);
    Gl gl;
    if (!gl.load()) {
        std::fprintf(stderr, "simple-vc: OpenGL functions missing\n");
        return 1;
    }

    glfwSetKeyCallback(window, on_key);
    glfwSetCharCallback(window, on_char);
    glfwSetMouseButtonCallback(window, on_button);
    glfwSetCursorPosCallback(window, on_cursor);
    glfwSetScrollCallback(window, on_scroll);
    glfwSetWindowFocusCallback(window, on_focus);
    glfwSetCursorEnterCallback(window, on_enter);
    glfwSetFramebufferSizeCallback(window, on_size);
    glfwSetWindowRefreshCallback(window, on_refresh);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;                // no imgui.ini in the working directory
    io.ConfigInputTextCursorBlink = false;   // a blinking caret would need constant redraws
    ImGui::StyleColorsDark();

    // Where window coordinates are pixels (Windows, X11), scale the UI by the
    // monitor's content scale. Where they are logical units with a denser
    // framebuffer (Wayland, macOS), ImGui gets the density from the backend.
    int ww = 0, wh = 0, fw = 0, fh = 0;
    glfwGetWindowSize(window, &ww, &wh);
    glfwGetFramebufferSize(window, &fw, &fh);
    float xscale = 1, yscale = 1;
    glfwGetWindowContentScale(window, &xscale, &yscale);
    float ui_scale = fw > ww ? 1.0f : std::max(1.0f, xscale);
    ImGui::GetStyle().ScaleAllSizes(ui_scale);
    ImGui::GetStyle().FontScaleDpi = ui_scale;
    const char* font = ui::load_fonts();

    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init("#version 130");

    {
        app::Client client(opt.config_dir, opt.null_audio ? audio::Backend::null_test : audio::Backend::system,
                           [] { glfwPostEmptyEvent(); });
        ui::ScreenState screens;

        auto start = Clock::now();
        auto seconds = [&] { return std::chrono::duration<double>(Clock::now() - start).count(); };
        bool screenshot_done = !opt.screenshot;
        std::optional<int> pending_room = opt.room;

        if (opt.connect) {
            // Test option: fill the connect screen and press Connect.
            std::string s = *opt.connect;
            auto colon = s.rfind(':');
            app::ConnectRequest r;
            r.host = s.substr(0, colon);
            r.port = colon == std::string::npos ? 24682 : static_cast<std::uint16_t>(std::stoi(s.substr(colon + 1)));
            r.name = opt.name;
            if (opt.password_file) {
                std::ifstream f(*opt.password_file);
                std::getline(f, r.password);
            }
            std::snprintf(screens.host.data(), screens.host.size(), "%s", r.host.c_str());
            std::snprintf(screens.name.data(), screens.name.size(), "%s", r.name.c_str());
            screens.port = r.port;
            screens.loaded = true;
            client.connect(std::move(r));
        }
        std::fprintf(stderr, "simple-vc: config %s, font %s\n", opt.config_dir.string().c_str(), font);

        // Draw a few frames before ever waiting: on Wayland a window only
        // appears once it has drawn something, and until then no event
        // would come to wake glfwWaitEvents.
        int extra_frames = 3;
        std::uint64_t drawn_version = ~std::uint64_t{0};   // forces the first frame
        int drawn_meter = -1;
        bool drawn_talking = false;
        int frames = 0;
        double next_report = 10;
        while (!glfwWindowShouldClose(window)) {
            app::Snapshot snap = client.snapshot();
            bool iconified = glfwGetWindowAttrib(window, GLFW_ICONIFIED) != 0;
            bool focused = glfwGetWindowAttrib(window, GLFW_FOCUSED) != 0;
            bool meter = snap.status == app::Status::connected && focused && !iconified;

            // How long we may sleep: until the next event, or a test deadline.
            double sleep = meter ? 0.05 : -1;   // -1: until something happens
            auto until = [&](double at) {
                double left = std::max(0.0, at - seconds());
                sleep = sleep < 0 ? left : std::min(sleep, left);
            };
            if (!screenshot_done) until(opt.screenshot_at);
            if (opt.quit_after) until(*opt.quit_after);

            if (extra_frames > 0) glfwPollEvents();
            else if (sleep < 0) glfwWaitEvents();
            else glfwWaitEventsTimeout(sleep);

            if (g_input) {
                extra_frames = 3;
                g_input = false;
            }
            if (opt.quit_after && seconds() >= *opt.quit_after) break;
            if (opt.verbose && seconds() >= next_report) {
                std::fprintf(stderr, "simple-vc: %d frames drawn in the last 10 s\n", frames);
                frames = 0;
                next_report += 10;
            }
            if (pending_room && snap.status == app::Status::connected && *pending_room < snap.rooms) {
                client.move_to_room(static_cast<std::uint8_t>(*pending_room));
                pending_room.reset();
            }
            if (iconified && screenshot_done) continue;

            // Draw only if something visible changed: the snapshot, the
            // meter by a whole dB step, the talking light, or input.
            snap = client.snapshot();
            int meter_step = meter ? static_cast<int>(std::clamp(client.input_level_db(), -70.0f, 0.0f)) : 0;
            bool talking = client.talking();
            bool changed = snap.version != drawn_version || (meter && meter_step != drawn_meter) ||
                           talking != drawn_talking;
            bool screenshot_due = !screenshot_done && seconds() >= opt.screenshot_at;
            if (extra_frames == 0 && !changed && !screenshot_due) continue;
            drawn_version = snap.version;
            drawn_meter = meter_step;
            drawn_talking = talking;
            frames++;

            ImGui_ImplOpenGL3_NewFrame();
            ImGui_ImplGlfw_NewFrame();
            ImGui::NewFrame();
            ui::draw(client, screens);
            ImGui::Render();
            glfwGetFramebufferSize(window, &fw, &fh);
            gl.Viewport(0, 0, fw, fh);
            gl.ClearColor(0.10f, 0.10f, 0.11f, 1.0f);
            gl.Clear(gl_color_buffer_bit);
            ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
            if (!screenshot_done && seconds() >= opt.screenshot_at) {
                bool ok = save_screenshot(gl, *opt.screenshot, fw, fh);
                std::fprintf(stderr, "simple-vc: screenshot %s%s\n", opt.screenshot->c_str(), ok ? "" : " FAILED");
                screenshot_done = true;   // once, even if it failed
            }
            glfwSwapBuffers(window);
            if (extra_frames > 0) extra_frames--;
        }
        ui::wipe_password(screens);
        // ~Client: END and BYE if connected, then the network thread stops.
    }

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}
