#include "core/screen.h"

#include <algorithm>
#include <utility>

namespace rdcli::core {

namespace {

// U+FFFD, shown for bytes that are not valid UTF-8.
constexpr char32_t kReplacement = 0xFFFD;

void append_utf8(std::string* out, char32_t c) {
    if (c < 0x80) {
        out->push_back(static_cast<char>(c));
    } else if (c < 0x800) {
        out->push_back(static_cast<char>(0xC0 | (c >> 6)));
        out->push_back(static_cast<char>(0x80 | (c & 0x3F)));
    } else if (c < 0x10000) {
        out->push_back(static_cast<char>(0xE0 | (c >> 12)));
        out->push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (c & 0x3F)));
    } else {
        out->push_back(static_cast<char>(0xF0 | (c >> 18)));
        out->push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
}

std::string encode_row(const std::u32string& row) {
    size_t end = row.size();
    while (end > 0 && row[end - 1] == U' ') {
        end--;
    }
    std::string out;
    for (size_t i = 0; i < end; i++) {
        append_utf8(&out, row[i]);
    }
    return out;
}

std::string trim(const std::string& s) {
    const size_t b = s.find_first_not_of(' ');
    if (b == std::string::npos) {
        return {};
    }
    return s.substr(b, s.find_last_not_of(' ') - b + 1);
}

}  // namespace

VtScreen::VtScreen(uint32_t rows, uint32_t cols)
    : rows_(rows > 0 ? rows : 24),
      cols_(cols > 0 ? cols : 80),
      grid_(rows_, std::u32string(cols_, U' ')) {}

std::string VtScreen::Row(size_t i) const {
    return i < grid_.size() ? encode_row(grid_[i]) : std::string();
}

std::vector<std::string> VtScreen::TakeScrolled() {
    return std::exchange(scrolled_, {});
}

void VtScreen::Put(char32_t c) {
    if (wrap_pending_) {
        wrap_pending_ = false;
        cx_ = 0;
        LineFeed();
    }
    grid_[cy_][cx_] = c;
    if (cx_ + 1 >= cols_) {
        wrap_pending_ = true;
    } else {
        cx_++;
    }
}

void VtScreen::LineFeed() {
    if (cy_ + 1 >= rows_) {
        ScrollUp(1);
    } else {
        cy_++;
    }
}

void VtScreen::ScrollUp(size_t n) {
    for (size_t i = 0; i < n && i < rows_; i++) {
        scrolled_.push_back(encode_row(grid_.front()));
        grid_.erase(grid_.begin());
        grid_.emplace_back(cols_, U' ');
    }
}

void VtScreen::ScrollDown(size_t n) {
    for (size_t i = 0; i < n && i < rows_; i++) {
        grid_.pop_back();
        grid_.emplace(grid_.begin(), cols_, U' ');
    }
}

void VtScreen::ClearRow(size_t r, size_t from, size_t to) {
    to = std::min(to, cols_);
    for (size_t i = from; i < to; i++) {
        grid_[r][i] = U' ';
    }
}

void VtScreen::Feed(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        const uint8_t b = p[i];
        switch (state_) {
        case State::Ground:
            if (utf8_need_ > 0) {
                if ((b & 0xC0) == 0x80) {
                    cp_ = (cp_ << 6) | (b & 0x3F);
                    if (--utf8_need_ == 0) {
                        Put(cp_);
                    }
                    break;
                }
                utf8_need_ = 0;
                Put(kReplacement);
            }
            if (b == 0x1B) {
                state_ = State::Esc;
            } else if (b < 0x20 || b == 0x7F) {
                Control(b);
            } else if (b < 0x80) {
                Put(b);
            } else if ((b & 0xE0) == 0xC0) {
                cp_ = b & 0x1F;
                utf8_need_ = 1;
            } else if ((b & 0xF0) == 0xE0) {
                cp_ = b & 0x0F;
                utf8_need_ = 2;
            } else if ((b & 0xF8) == 0xF0) {
                cp_ = b & 0x07;
                utf8_need_ = 3;
            } else {
                Put(kReplacement);
            }
            break;
        case State::Esc:
            EscDispatch(b);
            break;
        case State::EscInter:
            // Charset designation (ESC ( B and the like): one byte, ignored.
            state_ = State::Ground;
            break;
        case State::Csi:
            if (b >= 0x40 && b <= 0x7E) {
                CsiDispatch(b);
                state_ = State::Ground;
            } else if (b == 0x1B) {
                state_ = State::Esc;
            } else if (b >= 0x20) {
                csi_.push_back(static_cast<char>(b));
            }
            break;
        case State::Osc:
            // Window title and the like: skipped up to BEL or ST (ESC \).
            if (b == 0x07) {
                state_ = State::Ground;
            } else if (b == 0x1B) {
                state_ = State::OscEsc;
            }
            break;
        case State::OscEsc:
            state_ = State::Ground;
            break;
        }
    }
}

void VtScreen::Control(uint8_t b) {
    switch (b) {
    case '\r':
        cx_ = 0;
        wrap_pending_ = false;
        break;
    case '\n':
    case '\v':
    case '\f':
        wrap_pending_ = false;
        LineFeed();
        break;
    case '\b':
        if (cx_ > 0) {
            cx_--;
        }
        wrap_pending_ = false;
        break;
    case '\t':
        cx_ = std::min(cols_ - 1, (cx_ / 8 + 1) * 8);
        break;
    default:
        break;
    }
}

void VtScreen::EscDispatch(uint8_t b) {
    state_ = State::Ground;
    switch (b) {
    case '[':
        csi_.clear();
        state_ = State::Csi;
        break;
    case ']':
    case 'P':
    case 'X':
    case '^':
    case '_':
        state_ = State::Osc;
        break;
    case '(':
    case ')':
    case '*':
    case '+':
    case '#':
    case '%':
        state_ = State::EscInter;
        break;
    case '7':
        saved_cx_ = cx_;
        saved_cy_ = cy_;
        break;
    case '8':
        cx_ = saved_cx_;
        cy_ = saved_cy_;
        wrap_pending_ = false;
        break;
    case 'D':
        LineFeed();
        break;
    case 'E':
        cx_ = 0;
        LineFeed();
        break;
    case 'M':
        if (cy_ > 0) {
            cy_--;
        } else {
            ScrollDown(1);
        }
        break;
    case 'c':
        for (auto& row : grid_) {
            row.assign(cols_, U' ');
        }
        cx_ = cy_ = 0;
        wrap_pending_ = false;
        break;
    default:
        break;
    }
}

void VtScreen::CsiDispatch(uint8_t final) {
    // Private (?25l, >0q...) and intermediate-byte sequences only switch
    // modes; none of them moves text.
    if (!csi_.empty() && (csi_[0] < '0' || csi_[0] > ';')) {
        return;
    }
    std::vector<size_t> params;
    size_t cur = 0;
    bool have = false;
    for (char c : csi_) {
        if (c >= '0' && c <= '9') {
            cur = std::min<size_t>(cur * 10 + static_cast<size_t>(c - '0'), 100000);
            have = true;
        } else if (c == ';') {
            params.push_back(have ? cur : 0);
            cur = 0;
            have = false;
        } else {
            return;
        }
    }
    params.push_back(have ? cur : 0);
    const size_t p0 = params[0];
    const size_t n = p0 > 0 ? p0 : 1;
    const size_t p1 = params.size() > 1 && params[1] > 0 ? params[1] : 1;
    auto clamp_row = [&](size_t r) { return std::min(r, rows_ - 1); };
    auto clamp_col = [&](size_t c) { return std::min(c, cols_ - 1); };

    switch (final) {
    case 'A':
        cy_ = cy_ > n ? cy_ - n : 0;
        break;
    case 'B':
        cy_ = clamp_row(cy_ + n);
        break;
    case 'C':
        cx_ = clamp_col(cx_ + n);
        break;
    case 'D':
        cx_ = cx_ > n ? cx_ - n : 0;
        break;
    case 'E':
        cy_ = clamp_row(cy_ + n);
        cx_ = 0;
        break;
    case 'F':
        cy_ = cy_ > n ? cy_ - n : 0;
        cx_ = 0;
        break;
    case 'G':
    case '`':
        cx_ = clamp_col(n - 1);
        break;
    case 'd':
        cy_ = clamp_row(n - 1);
        break;
    case 'H':
    case 'f':
        cy_ = clamp_row(n - 1);
        cx_ = clamp_col(p1 - 1);
        break;
    case 'J':
        if (p0 == 0) {
            ClearRow(cy_, cx_, cols_);
            for (size_t r = cy_ + 1; r < rows_; r++) {
                ClearRow(r, 0, cols_);
            }
        } else if (p0 == 1) {
            for (size_t r = 0; r < cy_; r++) {
                ClearRow(r, 0, cols_);
            }
            ClearRow(cy_, 0, cx_ + 1);
        } else {
            for (size_t r = 0; r < rows_; r++) {
                ClearRow(r, 0, cols_);
            }
        }
        break;
    case 'K':
        if (p0 == 0) {
            ClearRow(cy_, cx_, cols_);
        } else if (p0 == 1) {
            ClearRow(cy_, 0, cx_ + 1);
        } else {
            ClearRow(cy_, 0, cols_);
        }
        break;
    case 'X':
        ClearRow(cy_, cx_, cx_ + n);
        break;
    case 'P': {
        auto& row = grid_[cy_];
        row.erase(cx_, std::min(n, cols_ - cx_));
        row.resize(cols_, U' ');
        break;
    }
    case '@': {
        auto& row = grid_[cy_];
        row.insert(cx_, std::min(n, cols_ - cx_), U' ');
        row.resize(cols_);
        break;
    }
    case 'L':
        for (size_t i = 0; i < n && cy_ + i < rows_; i++) {
            grid_.pop_back();
            grid_.emplace(grid_.begin() + static_cast<std::ptrdiff_t>(cy_), cols_, U' ');
        }
        break;
    case 'M':
        for (size_t i = 0; i < n && cy_ + i < rows_; i++) {
            grid_.erase(grid_.begin() + static_cast<std::ptrdiff_t>(cy_));
            grid_.emplace_back(cols_, U' ');
        }
        break;
    case 'S':
        ScrollUp(n);
        break;
    case 'T':
        ScrollDown(n);
        break;
    default:
        return;  // SGR (m) and the rest don't touch the grid
    }
    wrap_pending_ = false;
}

ShellCapture::ShellCapture(uint32_t rows, uint32_t cols, std::string begin_marker,
                           std::string end_prefix)
    : screen_(rows, cols), begin_(std::move(begin_marker)), end_prefix_(std::move(end_prefix)) {}

void ShellCapture::Feed(const uint8_t* p, size_t n) {
    if (state_ == State::Done) {
        return;
    }
    screen_.Feed(p, n);
    for (const auto& line : screen_.TakeScrolled()) {
        Commit(line);
    }
    if (state_ == State::Done) {
        return;
    }
    for (size_t r = 0; r < screen_.rows(); r++) {
        const std::string row = trim(screen_.Row(r));
        if (row == begin_) {
            started_ = true;
        }
        // The end row counts once the cursor has left it: the status after
        // the prefix may still be arriving while it sits there.
        int code = 0;
        if (ParseEnd(row, &code) && screen_.cursor_row() > r) {
            for (size_t i = 0; i <= r && state_ != State::Done; i++) {
                Commit(screen_.Row(i));
            }
            return;
        }
    }
}

std::vector<std::string> ShellCapture::TakeLines() {
    return std::exchange(out_, {});
}

void ShellCapture::Flush() {
    size_t last = 0;
    for (size_t r = 0; r < screen_.rows(); r++) {
        if (!screen_.Row(r).empty()) {
            last = r + 1;
        }
    }
    for (size_t r = 0; r < last && state_ != State::Done; r++) {
        Commit(screen_.Row(r));
    }
}

std::string ShellCapture::ScreenText() const {
    std::string out;
    for (size_t r = 0; r < screen_.rows(); r++) {
        const std::string row = screen_.Row(r);
        if (!row.empty()) {
            out += row;
            out += '\n';
        }
    }
    return out;
}

void ShellCapture::Commit(const std::string& line) {
    const std::string t = trim(line);
    switch (state_) {
    case State::Before:
        if (t == begin_) {
            started_ = true;
            state_ = State::In;
        }
        break;
    case State::In:
        if (ParseEnd(t, &exit_code_)) {
            state_ = State::Done;
        } else {
            out_.push_back(line);
        }
        break;
    case State::Done:
        break;
    }
}

bool ShellCapture::ParseEnd(const std::string& line, int* code) const {
    if (line.size() <= end_prefix_.size() || line.compare(0, end_prefix_.size(), end_prefix_) != 0) {
        return false;
    }
    const std::string status = line.substr(end_prefix_.size());
    if (status == "True") {
        *code = 0;
        return true;
    }
    if (status == "False") {
        *code = 1;
        return true;
    }
    if (status.size() > 3 || !std::all_of(status.begin(), status.end(),
                                          [](char c) { return c >= '0' && c <= '9'; })) {
        return false;
    }
    *code = std::stoi(status);
    return true;
}

}  // namespace rdcli::core
