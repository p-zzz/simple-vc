#include "ui/fonts.hpp"

#include <filesystem>
#include <system_error>

#include <imgui.h>

namespace ui {

namespace {

// Common places, in order of preference. A missing file is simply skipped.
const char* const text_fonts[] = {
#ifdef _WIN32
    "C:/Windows/Fonts/segoeui.ttf",
    "C:/Windows/Fonts/arial.ttf",
#else
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",                  // Arch
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",         // Debian, Ubuntu
    "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",           // Fedora
    "/usr/share/fonts/TTF/DejaVuSans.ttf",                         // Arch
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",             // Debian, Ubuntu
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",           // Fedora
#endif
};

const char* const cjk_fonts[] = {
#ifdef _WIN32
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/meiryo.ttc",
#else
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
#endif
};

bool exists(const char* path) {
    std::error_code ec;
    return std::filesystem::is_regular_file(path, ec);
}

}   // namespace

const char* load_fonts() {
    ImGuiIO& io = ImGui::GetIO();
    for (const char* path : text_fonts) {
        if (!exists(path) || !io.Fonts->AddFontFromFileTTF(path, base_font_size)) continue;
        for (const char* cjk : cjk_fonts) {
            if (!exists(cjk)) continue;
            ImFontConfig merge;
            merge.MergeMode = true;   // glyphs the first font lacks come from this one
            if (io.Fonts->AddFontFromFileTTF(cjk, base_font_size, &merge)) break;
        }
        return path;
    }
    io.Fonts->AddFontDefault();
    return "built-in";
}

}   // namespace ui
