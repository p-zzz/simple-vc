#pragma once
// Fonts for the UI. Display names are UTF-8 (é, ł, Ж, 日本), and ImGui's
// built-in font only has ASCII, so a system font is loaded when one is
// found, plus a CJK font merged into it when the system has one. With
// ImGui 1.92+, glyphs are rasterised on demand, so this costs little memory.

namespace ui {

inline constexpr float base_font_size = 16.0f;

// Call once after ImGui::CreateContext(). Returns the font file used, or
// "built-in" when no system font was found.
const char* load_fonts();

}   // namespace ui
