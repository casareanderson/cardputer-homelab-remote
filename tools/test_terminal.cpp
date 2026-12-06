#include "../src/wake/terminal_screen.h"
#include <cassert>
#include <cstdint>

constexpr bool cursorAndErase() {
    TerminalScreen t;
    t.append("hello\033[2;3HZ\033[1;2H\033[K");
    return t.cells[0][0][0].ch == 'h' && t.cells[0][0][1].ch == ' ' &&
           t.cells[0][1][2].ch == 'Z' && t.row == 0 && t.column == 1;
}
constexpr bool colours() {
    TerminalScreen t;
    t.append("\033[1;31;44mR\033[0mN\033[38;5;200mX");
    return t.cells[0][0][0].fg == 1 && t.cells[0][0][0].bg == 4 &&
        t.cells[0][0][0].flags == 1 && t.cells[0][0][1].fg == 7 && t.cells[0][0][2].fg == 200;
}
constexpr bool alternateScreen() {
    TerminalScreen t;
    t.append("main\033[?1049hother\033[?1049l!");
    return !t.alternate && t.cells[0][0][0].ch == 'm' && t.cells[0][0][4].ch == '!' &&
        t.cells[1][0][0].ch == 'o';
}
constexpr bool boundedResize() {
    TerminalScreen t;
    t.resize(400, 160); t.append("\033[9999;9999HX");
    if (t.columns != 40 || t.rows != 13 || t.row != 12 || t.column != 39) return false;
    t.resize(20, 6); t.append("\033[9999;9999HY");
    return t.row == 5 && t.column == 19 && t.cells[0][5][19].ch == 'Y';
}
constexpr bool wrapAndHistory() {
    TerminalScreen t;
    t.resize(3, 2); t.append("abcdefG");
    if (t.historyCount != 1 || t.cells[0][0][0].ch != 'd' || t.cells[0][1][0].ch != 'G') return false;
    t.review(1);
    return t.view(0, 0).ch == 'a' && t.view(1, 0).ch == 'd';
}
constexpr bool scrollingRegion() {
    TerminalScreen t;
    t.append("head\033[2;4r\033[2;1HA\033[3;1HB\033[4;1HC\r\nD");
    return t.cells[0][0][0].ch == 'h' && t.cells[0][1][0].ch == 'B' &&
           t.cells[0][2][0].ch == 'C' && t.cells[0][3][0].ch == 'D' && t.historyCount == 0;
}
constexpr bool insertDelete() {
    TerminalScreen t;
    t.append("abcd\033[1;2H\033[2@XY\033[1;5H\033[P");
    return t.cells[0][0][0].ch == 'a' && t.cells[0][0][1].ch == 'X' &&
        t.cells[0][0][2].ch == 'Y' && t.cells[0][0][3].ch == 'b' && t.cells[0][0][4].ch == 'd';
}
constexpr bool parserBounds() {
    TerminalScreen t;
    t.append("\033[99999999999999999999999999999999999999999999999;999999999999H");
    if (t.row != 12 || t.column != 39) return false;
    t.append("\033[1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1m");
    return t.fg == 7 && t.flags == 0;
}
constexpr bool historyRing() {
    TerminalScreen t;
    t.resize(1, 2);
    for (int i = 0; i < 100; ++i) { t.put('A' + i % 26); t.append("\r\n"); }
    t.review(1000);
    return t.historyCount == 80 && t.reviewOffset == 80 && t.view(0, 0).ch == 'T';
}
constexpr bool controlsAndReplies() {
    TerminalScreen t;
    t.append("\033]0;hidden\007ok\033[?1h\033[5n");
    return t.cells[0][0][0].ch == 'o' && t.cells[0][0][1].ch == 'k' && t.applicationCursor &&
        t.replyLength == 4 && t.reply[0] == 27 && t.reply[3] == 'n';
}
static_assert(cursorAndErase(), "cursor movement/erase");
static_assert(colours(), "SGR colours");
static_assert(alternateScreen(), "alternate screen restoration");
static_assert(boundedResize(), "screen bounds and zoom");
static_assert(wrapAndHistory(), "wrapping and history");
static_assert(scrollingRegion(), "scroll regions");
static_assert(insertDelete(), "insert and delete");
static_assert(parserBounds(), "hostile parameter bounds");
static_assert(historyRing(), "history ring bounds/order");
static_assert(controlsAndReplies(), "OSC suppression, cursor mode and replies");

int main() {
    TerminalScreen t;
    uint32_t random = 0x49a53c81;
    // Native CI runs this under ASan/UBSan. Include arbitrary received bytes,
    // repeated resizing and review while output is still arriving.
    for (int i = 0; i < 100000; ++i) {
        random ^= random << 13; random ^= random >> 17; random ^= random << 5;
        t.put(random & 255);
        if (i % 97 == 0) t.resize(random % 60, random % 24);
        if (i % 71 == 0) t.review(int(random % 200) - 100);
        assert(t.row >= 0 && t.row < t.rows && t.column >= 0 && t.column < t.columns);
        assert(t.scrollTop >= 0 && t.scrollBottom < t.rows && t.scrollTop <= t.scrollBottom);
        assert(t.historyCount <= TerminalScreen::historyLines && t.reviewOffset <= t.historyCount);
        (void)t.view(random % t.rows, random % t.columns);
    }
}
