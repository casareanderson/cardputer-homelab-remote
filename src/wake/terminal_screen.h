// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <cstdint>
#include <cstring>
#include <cstdio>

// Bounded VT100-style terminal. ASCII glyphs; UTF-8 box drawing has an ASCII
// fallback. Screen, parser, history and reply buffers never allocate from heap.
struct TerminalScreen {
    static constexpr int maxColumns = 40, maxRows = 13, historyLines = 80;
    struct Cell {
        uint8_t ch, fg, bg, flags;
        constexpr Cell(uint8_t c = ' ', uint8_t f = 7, uint8_t b = 0, uint8_t a = 0)
            : ch(c), fg(f), bg(b), flags(a) {}
    };
    Cell cells[2][maxRows][maxColumns], history[historyLines][maxColumns];
    int columns = maxColumns, rows = maxRows, row = 0, column = 0;
    int historyStart = 0, historyCount = 0, reviewOffset = 0;
    int scrollTop = 0, scrollBottom = maxRows - 1, savedRow = 0, savedColumn = 0;
    int primaryRow = 0, primaryColumn = 0;
    bool alternate = false, cursorVisible = true, applicationCursor = false;
    bool autoWrap = true, wrapPending = false, originMode = false;
    uint8_t fg = 7, bg = 0, flags = 0;
    enum Escape { None, Start, Csi, Osc, OscEnd, Charset } escape = None;
    int params[16] = {}, paramIndex = 0, sequenceLength = 0;
    bool privateSequence = false, invalidSequence = false;
    uint32_t unicode = 0; int utfRemaining = 0;
    char reply[64] = {}; size_t replyLength = 0;

    static constexpr int bounded(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
    constexpr Cell blank() const { return {' ', fg, bg, flags}; }
    constexpr Cell &at(int r, int c) { return cells[alternate ? 1 : 0][r][c]; }
    constexpr TerminalScreen() : cells{}, history{} { clear(); }
    constexpr void clearBuffer(int b) {
        for (int r = 0; r < maxRows; ++r)
            for (int c = 0; c < maxColumns; ++c) cells[b][r][c] = blank();
    }
    constexpr void clear() {
        row = column = savedRow = savedColumn = primaryRow = primaryColumn = 0;
        scrollTop = 0; scrollBottom = rows - 1;
        alternate = false; cursorVisible = autoWrap = true;
        applicationCursor = wrapPending = originMode = false;
        fg = 7; bg = flags = 0;
        escape = None; utfRemaining = 0; replyLength = 0;
        historyStart = historyCount = reviewOffset = 0;
        clearBuffer(0); clearBuffer(1);
    }
    constexpr void resize(int cols, int lines) {
        columns = bounded(cols, 1, maxColumns); rows = bounded(lines, 1, maxRows);
        // Resizing intentionally clears the screen. The server gets SIGWINCH;
        // history is retained for review, with long lines cropped when zoomed.
        row = column = savedRow = savedColumn = primaryRow = primaryColumn = 0;
        scrollTop = 0; scrollBottom = rows - 1; wrapPending = false;
        escape = None; utfRemaining = 0;
        clearBuffer(0); clearBuffer(1);
    }
    constexpr void review(int delta) { reviewOffset = bounded(reviewOffset + delta, 0, historyCount); }
    constexpr const Cell &view(int r, int c) const {
        r = bounded(r, 0, rows - 1); c = bounded(c, 0, columns - 1);
        if (alternate || reviewOffset == 0) return cells[alternate ? 1 : 0][r][c];
        int index = historyCount - reviewOffset + r;
        if (index < historyCount) return history[(historyStart + index) % historyLines][c];
        return cells[0][bounded(index - historyCount, 0, rows - 1)][c];
    }
    constexpr void rememberLine() {
        if (historyCount == historyLines) {
            for (int c = 0; c < maxColumns; ++c) history[historyStart][c] = cells[0][0][c];
            historyStart = (historyStart + 1) % historyLines;
        } else {
            for (int c = 0; c < maxColumns; ++c) history[(historyStart + historyCount) % historyLines][c] = cells[0][0][c];
            ++historyCount;
        }
        if (reviewOffset) reviewOffset = bounded(reviewOffset + 1, 0, historyCount);
    }
    constexpr void eraseLine(int r, int first, int last) {
        r = bounded(r, 0, rows - 1);
        for (int c = bounded(first, 0, columns); c <= last && c < columns; ++c) at(r, c) = blank();
    }
    constexpr void scrollUp(int count, int top = -1) {
        if (top < 0) top = scrollTop;
        if (top < scrollTop || top > scrollBottom) return;
        count = bounded(count, 0, scrollBottom - top + 1);
        while (count--) {
            if (!alternate && top == 0 && scrollBottom == rows - 1) rememberLine();
            for (int r = top; r < scrollBottom; ++r)
                for (int c = 0; c < maxColumns; ++c) at(r, c) = at(r + 1, c);
            eraseLine(scrollBottom, 0, columns - 1);
        }
    }
    constexpr void scrollDown(int count, int top = -1) {
        if (top < 0) top = scrollTop;
        if (top < scrollTop || top > scrollBottom) return;
        count = bounded(count, 0, scrollBottom - top + 1);
        while (count--) {
            for (int r = scrollBottom; r > top; --r)
                for (int c = 0; c < maxColumns; ++c) at(r, c) = at(r - 1, c);
            eraseLine(top, 0, columns - 1);
        }
    }
    constexpr void newline() {
        wrapPending = false;
        if (row == scrollBottom) scrollUp(1);
        else row = bounded(row + 1, 0, rows - 1);
    }
    constexpr void glyph(uint8_t ch) {
        if (wrapPending && autoWrap) { column = 0; newline(); }
        wrapPending = false;
        at(row, column) = {ch, fg, bg, flags};
        if (column == columns - 1) wrapPending = autoWrap;
        else ++column;
    }
    constexpr int arg(int i, int defaultValue = 1, bool zeroIsDefault = true) const {
        int v = i <= paramIndex ? params[i] : -1;
        return v < 0 || (zeroIsDefault && v == 0) ? defaultValue : v;
    }
    constexpr void respond(const char *s) {
        size_t n = 0; while (s[n]) ++n;
        if (replyLength + n < sizeof(reply)) {
            for (size_t i = 0; i < n; ++i) reply[replyLength + i] = s[i]; replyLength += n; reply[replyLength] = 0;
        }
    }
    constexpr void mode(bool set) {
        if (!privateSequence) return;
        for (int i = 0; i <= paramIndex; ++i) {
            switch (params[i]) {
                case 1: applicationCursor = set; break;
                case 6: originMode = set; row = set ? scrollTop : 0; column = 0; break;
                case 7: autoWrap = set; break;
                case 25: cursorVisible = set; break;
                case 47: case 1047: case 1049:
                    if (set && !alternate) {
                        primaryRow = row; primaryColumn = column;
                        alternate = true; reviewOffset = 0;
                        clearBuffer(1); row = column = 0;
                    } else if (!set && alternate) {
                        alternate = false;
                        row = bounded(primaryRow, 0, rows - 1);
                        column = bounded(primaryColumn, 0, columns - 1);
                    }
                    break;
                default: break;
            }
        }
    }
    constexpr void csi(unsigned char c) {
        if (invalidSequence) return;
        wrapPending = false;
        if (c == 'h' || c == 'l') { mode(c == 'h'); return; }
        if (privateSequence) return;
        const int low = originMode ? scrollTop : 0;
        const int high = originMode ? scrollBottom : rows - 1;
        switch (c) {
            case 'A': row = bounded(row - arg(0), low, high); break;
            case 'B': case 'e': row = bounded(row + arg(0), low, high); break;
            case 'C': case 'a': column = bounded(column + arg(0), 0, columns - 1); break;
            case 'D': column = bounded(column - arg(0), 0, columns - 1); break;
            case 'E': row = bounded(row + arg(0), low, high); column = 0; break;
            case 'F': row = bounded(row - arg(0), low, high); column = 0; break;
            case 'G': case '`': column = bounded(arg(0) - 1, 0, columns - 1); break;
            case 'd': row = bounded(arg(0) - 1 + low, low, high); break;
            case 'H': case 'f':
                row = bounded(arg(0) - 1 + low, low, high);
                column = bounded(arg(1) - 1, 0, columns - 1); break;
            case 'J': {
                int p = arg(0, 0, false);
                if (p == 0) { eraseLine(row, column, columns - 1); for (int r = row + 1; r < rows; ++r) eraseLine(r, 0, columns - 1); }
                else if (p == 1) { for (int r = 0; r < row; ++r) eraseLine(r, 0, columns - 1); eraseLine(row, 0, column); }
                else if (p == 2) { for (int r = 0; r < rows; ++r) eraseLine(r, 0, columns - 1); }
                else if (p == 3) historyStart = historyCount = reviewOffset = 0;
                break;
            }
            case 'K': {
                int p = arg(0, 0, false);
                if (p == 0) eraseLine(row, column, columns - 1);
                else if (p == 1) eraseLine(row, 0, column);
                else if (p == 2) eraseLine(row, 0, columns - 1);
                break;
            }
            case 'L': if (row >= scrollTop && row <= scrollBottom) scrollDown(arg(0), row); break;
            case 'M': if (row >= scrollTop && row <= scrollBottom) scrollUp(arg(0), row); break;
            case 'S': scrollUp(arg(0)); break;
            case 'T': scrollDown(arg(0)); break;
            case 'P': {
                int n = bounded(arg(0), 1, columns - column);
                for (int i = column; i < columns - n; ++i) at(row, i) = at(row, i + n);
                eraseLine(row, columns - n, columns - 1); break;
            }
            case '@': {
                int n = bounded(arg(0), 1, columns - column);
                for (int i = columns - 1; i >= column + n; --i) at(row, i) = at(row, i - n);
                eraseLine(row, column, column + n - 1); break;
            }
            case 'X': eraseLine(row, column, column + bounded(arg(0), 1, columns) - 1); break;
            case 'r': {
                int t = bounded(arg(0) - 1, 0, rows - 1), b = bounded(arg(1, rows) - 1, 0, rows - 1);
                if (t < b) { scrollTop = t; scrollBottom = b; row = originMode ? t : 0; column = 0; }
                break;
            }
            case 's': savedRow = row; savedColumn = column; break;
            case 'u': row = bounded(savedRow, 0, rows - 1); column = bounded(savedColumn, 0, columns - 1); break;
            case 'm':
                for (int i = 0; i <= paramIndex; ++i) {
                    int p = params[i] < 0 ? 0 : params[i];
                    if (p == 0) { fg = 7; bg = flags = 0; }
                    else if (p == 1) flags |= 1;
                    else if (p == 22) flags &= ~1;
                    else if (p == 7) flags |= 2;
                    else if (p == 27) flags &= ~2;
                    else if (p == 39) fg = 7;
                    else if (p == 49) bg = 0;
                    else if (p >= 30 && p <= 37) fg = p - 30;
                    else if (p >= 40 && p <= 47) bg = p - 40;
                    else if (p >= 90 && p <= 97) fg = p - 90 + 8;
                    else if (p >= 100 && p <= 107) bg = p - 100 + 8;
                    else if ((p == 38 || p == 48) && i + 2 <= paramIndex && params[i + 1] == 5) {
                        uint8_t v = bounded(params[i + 2], 0, 255); if (p == 38) fg = v; else bg = v; i += 2;
                    } else if ((p == 38 || p == 48) && i + 4 <= paramIndex && params[i + 1] == 2) {
                        // Quantise true colour to the 6x6x6 palette.
                        int v = 16 + 36 * (bounded(params[i + 2], 0, 255) * 5 / 255)
                                   + 6 * (bounded(params[i + 3], 0, 255) * 5 / 255)
                                       + (bounded(params[i + 4], 0, 255) * 5 / 255);
                        if (p == 38) fg = v; else bg = v; i += 4;
                    }
                }
                break;
            case 'n':
                if (arg(0, 0, false) == 5) respond("\033[0n");
                else if (arg(0, 0, false) == 6) { char b[24] = {}; snprintf(b, sizeof(b), "\033[%d;%dR", row + 1, column + 1); respond(b); }
                break;
            case 'c': respond("\033[?1;2c"); break;
            default: break;
        }
    }
    constexpr void put(unsigned char c) {
        if (escape == Osc || escape == OscEnd) {
            if (c == 7 || (escape == OscEnd && c == '\\')) escape = None;
            else escape = c == 27 ? OscEnd : Osc;
            return;
        }
        if (c == 27) { escape = Start; utfRemaining = 0; return; }
        if (c == 0x18 || c == 0x1a) { escape = None; utfRemaining = 0; return; }
        if (escape == Charset) { escape = None; return; }
        if (escape == Start) {
            escape = None; wrapPending = false;
            switch (c) {
                case '[':
                    escape = Csi; paramIndex = sequenceLength = 0; privateSequence = invalidSequence = false;
                    for (int &p : params) p = -1;
                    break;
                case ']': case 'P': case '^': case '_': escape = Osc; break;
                case '(': case ')': case '*': case '+': escape = Charset; break;
                case '7': savedRow = row; savedColumn = column; break;
                case '8': row = bounded(savedRow, 0, rows - 1); column = bounded(savedColumn, 0, columns - 1); break;
                case 'D': newline(); break;
                case 'E': column = 0; newline(); break;
                case 'M': if (row == scrollTop) scrollDown(1); else row = bounded(row - 1, 0, rows - 1); break;
                case 'c': clear(); break;
                default: break;
            }
            return;
        }
        if (escape == Csi) {
            if (c < 32) return;
            if (c >= 0x40 && c <= 0x7e) { csi(c); escape = None; return; }
            if (invalidSequence) return;
            if (++sequenceLength > 96) { invalidSequence = true; return; }
            if (c == '?' && sequenceLength == 1) privateSequence = true;
            else if (c >= '0' && c <= '9') params[paramIndex] = bounded((params[paramIndex] < 0 ? 0 : params[paramIndex]) * 10 + c - '0', 0, 9999);
            else if (c == ';' && paramIndex < 15) ++paramIndex;
            else invalidSequence = true;
            return;
        }
        if (utfRemaining) {
            if ((c & 0xc0) == 0x80) {
                unicode = (unicode << 6) | (c & 0x3f);
                if (--utfRemaining == 0) glyph(unicode >= 0x2500 && unicode <= 0x257f ?
                    (unicode == 0x2500 || unicode == 0x2501 ? '-' : unicode == 0x2502 || unicode == 0x2503 ? '|' : '+') : '?');
                return;
            }
            utfRemaining = 0; glyph('?');
        }
        if (c >= 0xc2 && c <= 0xf4) { unicode = c & (c < 0xe0 ? 0x1f : c < 0xf0 ? 0x0f : 7); utfRemaining = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3; return; }
        if (c == '\r') { column = 0; wrapPending = false; }
        else if (c == '\n' || c == '\v' || c == '\f') newline();
        else if (c == '\b' || c == 127) { column = bounded(column - 1, 0, columns - 1); wrapPending = false; }
        else if (c == '\t') { column = bounded((column / 8 + 1) * 8, 0, columns - 1); wrapPending = false; }
        else if (c >= 32 && c <= 126) glyph(c);
    }
    constexpr void append(const char *s) { while (*s) put(static_cast<unsigned char>(*s++)); }
};
