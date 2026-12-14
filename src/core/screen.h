#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rdcli::core {

// Minimal VT screen model for one-shot `sh`. A Windows ConPTY does not send a
// plain byte stream: it renders a screen (clears it, repaints rows with
// cursor positioning, redraws the prompt), so the same text can arrive more
// than once and stripping escape codes is not enough. Feeding the output
// through this model and reading the rows back gives what the screen shows.
class VtScreen {
public:
    VtScreen(uint32_t rows, uint32_t cols);

    void Feed(const uint8_t* p, size_t n);

    size_t rows() const { return grid_.size(); }
    // Row text as UTF-8 with trailing blanks removed.
    std::string Row(size_t i) const;
    size_t cursor_row() const { return cy_; }
    // Rows that scrolled off the top since the last call, oldest first.
    std::vector<std::string> TakeScrolled();

private:
    enum class State { Ground, Esc, EscInter, Csi, Osc, OscEsc };

    void Put(char32_t c);
    void LineFeed();
    void ScrollUp(size_t n);
    void ScrollDown(size_t n);
    void ClearRow(size_t r, size_t from, size_t to);
    void Control(uint8_t b);
    void EscDispatch(uint8_t b);
    void CsiDispatch(uint8_t final);

    size_t rows_;
    size_t cols_;
    std::vector<std::u32string> grid_;
    size_t cx_ = 0;
    size_t cy_ = 0;
    size_t saved_cx_ = 0;
    size_t saved_cy_ = 0;
    // Set after writing the last column: the next printable char wraps.
    bool wrap_pending_ = false;
    std::vector<std::string> scrolled_;

    State state_ = State::Ground;
    std::string csi_;
    char32_t cp_ = 0;
    int utf8_need_ = 0;
};

// Extracts one command's output from a shell session. The command is sent as
//   echo <begin>; <command>; echo <end-prefix>$?
// with the markers split by '' in the typed text, so only the shell's own
// output of the echo matches them, never the echoed input line. Lines
// between the two marker rows are the command's output; the status after
// the end prefix is $? (True/False in PowerShell, a number in sh).
class ShellCapture {
public:
    ShellCapture(uint32_t rows, uint32_t cols, std::string begin_marker,
                 std::string end_prefix);

    void Feed(const uint8_t* p, size_t n);
    // Finished output lines since the last call, in order.
    std::vector<std::string> TakeLines();
    // Takes everything still on the screen as output (on EOF or idle stop).
    void Flush();

    bool started() const { return started_; }
    bool finished() const { return state_ == State::Done; }
    int exit_code() const { return exit_code_; }
    // Current screen, for diagnostics when the markers never show up.
    std::string ScreenText() const;

private:
    enum class State { Before, In, Done };

    void Commit(const std::string& line);
    bool ParseEnd(const std::string& line, int* code) const;

    VtScreen screen_;
    std::string begin_;
    std::string end_prefix_;
    State state_ = State::Before;
    bool started_ = false;
    int exit_code_ = 0;
    std::vector<std::string> out_;
};

}  // namespace rdcli::core
