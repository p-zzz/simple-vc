#include "ui/screens.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include <imgui.h>

#include "audio/mixer.hpp"
#include "proto/name.hpp"

namespace ui {

namespace {

const ImVec4 red(1.0f, 0.45f, 0.40f, 1.0f);
const ImVec4 yellow(1.0f, 0.85f, 0.35f, 1.0f);
const ImVec4 grey(0.65f, 0.65f, 0.65f, 1.0f);

// The meter and the threshold slider share this range.
constexpr float meter_min_db = -70.0f;
constexpr float meter_max_db = 0.0f;

void wrapped(const ImVec4& color, const std::string& text) {
    ImGui::PushStyleColor(ImGuiCol_Text, color);
    ImGui::TextWrapped("%s", text.c_str());
    ImGui::PopStyleColor();
}

// A small round speaking indicator, drawn (not a font glyph, so it works
// with any font).
void speaking_dot(bool on) {
    float size = ImGui::GetTextLineHeight();
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImU32 color = on ? IM_COL32(80, 220, 100, 255) : IM_COL32(90, 90, 90, 255);
    ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), size * 0.3f, color);
    ImGui::Dummy(ImVec2(size, size));
    ImGui::SameLine();
}

// The input level bar with a mark at the threshold, so it can be set by eye.
void level_meter(float level_db, float threshold_db, bool talking) {
    float width = ImGui::GetContentRegionAvail().x;
    float height = ImGui::GetFrameHeight() * 0.6f;
    ImVec2 p = ImGui::GetCursorScreenPos();
    auto x_of = [&](float db) {
        float t = (std::clamp(db, meter_min_db, meter_max_db) - meter_min_db) / (meter_max_db - meter_min_db);
        return p.x + t * width;
    };
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p, ImVec2(p.x + width, p.y + height), IM_COL32(55, 55, 60, 255));
    dl->AddRect(p, ImVec2(p.x + width, p.y + height), IM_COL32(90, 90, 95, 255));
    ImU32 fill = talking ? IM_COL32(80, 200, 100, 255) : IM_COL32(110, 130, 160, 255);
    dl->AddRectFilled(p, ImVec2(x_of(level_db), p.y + height), fill);
    float tx = x_of(threshold_db);
    dl->AddLine(ImVec2(tx, p.y - 2), ImVec2(tx, p.y + height + 2), IM_COL32(255, 210, 80, 255), 2.0f);
    ImGui::Dummy(ImVec2(width, height));
}

std::string status_line(const app::Snapshot& s) {
    std::string line;
    switch (s.status) {
        case app::Status::idle:         line = "Not connected"; break;
        case app::Status::connected:    line = "Connected to " + s.server; break;
        case app::Status::connecting:
        case app::Status::reconnecting:
            // The connection's own words ("reconnecting to ...", "checking the password ...").
            line = s.status_text;
            if (!line.empty() && line[0] >= 'a' && line[0] <= 'z') line[0] = static_cast<char>(line[0] - 'a' + 'A');
            break;
        case app::Status::failed:       line = "Not connected"; break;
    }
    if (s.status == app::Status::connected && s.rtt) {
        double ms = static_cast<double>(s.rtt->count()) / 1000.0;
        char text[32];
        if (ms < 1.0) std::snprintf(text, sizeof text, "  |  <1 ms");
        else std::snprintf(text, sizeof text, "  |  %.0f ms", ms);
        line += text;
    }
    return line;
}

void draw_status(const app::Client& client, const app::Snapshot& s) {
    ImGui::Separator();
    std::string warn = client.file_warning();
    if (!warn.empty()) wrapped(yellow, warn);
    if (!s.audio_warning.empty()) wrapped(yellow, s.audio_warning);
    wrapped(grey, status_line(s));
}

// ---- connect screen ----------------------------------------------------------------

void connect_screen(app::Client& client, ScreenState& st, const app::Snapshot& s) {
    ImGui::TextUnformatted("Connect to a server");
    ImGui::Spacing();

    float label_w = ImGui::CalcTextSize("Password").x + ImGui::GetStyle().ItemSpacing.x * 2;
    auto label = [&](const char* text) {
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted(text);
        ImGui::SameLine(label_w);
        ImGui::SetNextItemWidth(-1);
    };

    label("Address");
    ImGui::InputTextWithHint("##host", "host name or IP address", st.host.data(), st.host.size());
    label("Port");
    if (ImGui::InputInt("##port", &st.port, 0)) st.port = std::clamp(st.port, 1, 65535);

    std::string host = st.host.data();
    auto port = static_cast<std::uint16_t>(st.port);
    auto known = host.empty() ? std::nullopt : client.known_server(host, port);
    bool enrolling = !known || st.enroll_again;
    bool busy = s.status == app::Status::connecting;

    if (known && !st.enroll_again) {
        ImGui::Spacing();
        wrapped(grey, "You are enrolled on this server as \"" + known->name + "\". No password needed.");
    } else {
        label("Name");
        ImGui::InputTextWithHint("##name", "how others see you", st.name.data(), st.name.size());
        label("Password");
        ImGui::InputText("##password", st.password.data(), st.password.size(), ImGuiInputTextFlags_Password);
        wrapped(grey, "The password is only needed the first time on a server. It is never saved.");
    }

    // Check the name here: the server drops some bad names without a word.
    auto name_check = proto::check_name(st.name.data());
    bool name_ok = !enrolling || name_check == proto::NameError::ok;
    if (enrolling && st.name[0] != '\0' && !name_ok) wrapped(red, proto::name_error_text(name_check));

    ImGui::Spacing();
    if (busy) {
        if (ImGui::Button("Cancel")) client.disconnect();
    } else {
        ImGui::BeginDisabled(host.empty() || !name_ok);
        if (ImGui::Button(enrolling ? "Connect and enroll" : "Connect")) {
            app::ConnectRequest r;
            r.host = host;
            r.port = port;
            r.name = st.name.data();
            r.password = st.password.data();
            r.enroll = st.enroll_again;
            client.connect(std::move(r));
        }
        ImGui::EndDisabled();
    }

    // What went wrong last time, and the way out.
    if (s.status == app::Status::failed) {
        ImGui::Spacing();
        wrapped(red, s.status_text);
        if (s.problem == app::Problem::identity_changed) {
            // Never reconnect on our own here (brief 3.1): the person decides.
            if (ImGui::Button("Forget this server's key")) {
                client.forget_server(host, port);
                st.enroll_again = false;
            }
        } else if (s.problem == app::Problem::not_enrolled && known && !st.enroll_again) {
            if (ImGui::Button("Enroll again with the password")) st.enroll_again = true;
        }
    } else if (!s.status_text.empty() && s.status == app::Status::idle && s.problem == app::Problem::none &&
               !s.server.empty()) {
        ImGui::Spacing();
        wrapped(grey, s.status_text);
    }
}

// ---- call screen ----------------------------------------------------------------------

void person_controls(app::Client& client, ScreenState& st, const app::Settings& settings,
                     const proto::RosterEntry& e) {
    app::Volume v;
    if (auto it = st.editing.find(e.name); it != st.editing.end()) v = it->second;
    else if (auto it2 = settings.volumes.find(e.name); it2 != settings.volumes.end()) v = it2->second;

    ImGui::SameLine();
    float avail = ImGui::GetContentRegionAvail().x;
    float mute_w = ImGui::GetFrameHeight() + ImGui::CalcTextSize("mute").x + ImGui::GetStyle().ItemInnerSpacing.x;
    float slider_w = std::max(60.0f, std::min(160.0f, avail - mute_w - ImGui::GetStyle().ItemSpacing.x));
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + std::max(0.0f, avail - slider_w - mute_w -
                                                                   ImGui::GetStyle().ItemSpacing.x));
    ImGui::SetNextItemWidth(slider_w);
    if (ImGui::SliderFloat("##vol", &v.db, audio::min_gain_db, audio::max_gain_db, "%+.0f dB")) {
        st.editing[e.name] = v;
        client.set_volume(e.name, v, false);   // hear it at once while dragging
    }
    if (ImGui::IsItemDeactivatedAfterEdit()) {
        client.set_volume(e.name, v, true);    // saved when let go
        st.editing.erase(e.name);
    }
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Volume for %s. Ctrl+click to type a value.", e.name.c_str());
    ImGui::SameLine();
    if (ImGui::Checkbox("mute", &v.muted)) client.set_volume(e.name, v, true);
}

void call_screen(app::Client& client, ScreenState& st, const app::Snapshot& s) {
    // Top: who we are, own mute, disconnect.
    std::string me = s.enrolled_name.empty() ? "you" : s.enrolled_name;
    ImGui::AlignTextToFramePadding();
    ImGui::Text("%s", me.c_str());
    ImGui::SameLine();
    bool muted = s.self_muted;
    if (ImGui::Checkbox("Mute me", &muted)) client.set_self_muted(muted);
    float dw = ImGui::CalcTextSize("Disconnect").x + ImGui::GetStyle().FramePadding.x * 2;
    ImGui::SameLine(ImGui::GetContentRegionMax().x - dw);
    if (ImGui::Button("Disconnect")) client.disconnect();

    // Input level and voice activation threshold.
    app::Settings settings = client.settings();
    float level = client.input_level_db();
    bool talking = client.talking();
    ImGui::Spacing();
    ImGui::TextColored(talking ? ImVec4(0.4f, 0.9f, 0.5f, 1) : grey, muted ? "Microphone (muted)" : talking ? "Microphone: talking" : "Microphone");
    level_meter(level, settings.threshold_db, talking && !muted);
    float threshold = settings.threshold_db;
    ImGui::SetNextItemWidth(-1);
    if (ImGui::SliderFloat("##threshold", &threshold, meter_min_db, meter_max_db, "talk above %.0f dB")) {
        client.set_threshold_db(threshold);
    }
    if (ImGui::IsItemDeactivatedAfterEdit()) client.save();
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Voice activation: you are sent when the bar is past the yellow mark.");
    }
    // Push-to-talk would get its key setting here (v2).

    // Rooms and people.
    ImGui::Spacing();
    ImGui::Separator();
    float status_h = ImGui::GetTextLineHeightWithSpacing() * 2 + ImGui::GetStyle().ItemSpacing.y * 2;
    ImGui::BeginChild("rooms", ImVec2(0, -status_h));
    if (s.status == app::Status::reconnecting) wrapped(yellow, "Connection lost. Reconnecting...");
    for (int r = 0; r < s.rooms; r++) {
        auto room = static_cast<std::uint8_t>(r);
        int count = static_cast<int>(std::count_if(s.roster.begin(), s.roster.end(),
                                                   [&](const proto::RosterEntry& e) { return e.room == room; }));
        char title[64];
        std::snprintf(title, sizeof title, "Room %d%s", r + 1, count > 0 ? "" : "  (empty)");
        ImGui::PushID(r);
        if (ImGui::Selectable(title, room == s.room, ImGuiSelectableFlags_AllowDoubleClick) &&
            ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && room != s.room) {
            client.move_to_room(room);
        }
        if (ImGui::IsItemHovered() && room != s.room) ImGui::SetTooltip("Double-click to move here");
        ImGui::Indent();
        for (const auto& e : s.roster) {
            if (e.room != room) continue;
            ImGui::PushID(e.id);
            ImGui::AlignTextToFramePadding();
            bool is_me = e.id == s.my_id;
            speaking_dot(is_me ? (talking && !muted) : s.speaking.count(e.id) > 0);
            ImGui::TextUnformatted(e.name.c_str());
            if (is_me) {
                ImGui::SameLine();
                ImGui::TextColored(grey, "(you)");
            } else {
                person_controls(client, st, settings, e);
            }
            ImGui::PopID();
        }
        ImGui::Unindent();
        ImGui::PopID();
    }
    ImGui::EndChild();
}

}   // namespace

void wipe_password(ScreenState& s) {
    std::memset(s.password.data(), 0, s.password.size());
}

void draw(app::Client& client, ScreenState& st) {
    app::Snapshot s = client.snapshot();

    if (!st.loaded) {
        app::Settings settings = client.settings();
        std::snprintf(st.host.data(), st.host.size(), "%s", settings.host.c_str());
        std::snprintf(st.name.data(), st.name.size(), "%s", settings.name.c_str());
        st.port = settings.port;
        st.loaded = true;
    }
    // Once connected the password has done its job: forget it.
    if (s.status == app::Status::connected) {
        wipe_password(st);
        st.enroll_again = false;
    }

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::Begin("simple-vc", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings |
                     ImGuiWindowFlags_NoBringToFrontOnFocus);

    bool in_call = s.status == app::Status::connected || s.status == app::Status::reconnecting;
    if (in_call) call_screen(client, st, s);
    else connect_screen(client, st, s);
    draw_status(client, s);
    ImGui::End();
}

}   // namespace ui
