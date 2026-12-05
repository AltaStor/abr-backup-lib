// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Unit test entry point
//

#include <gtest/gtest.h>

#include <iostream>
#include <mutex>
#include <string>

namespace
{
    //
    // A text buffer that several threads may write to at once, as ChainDecoder's threads do when backuplib reports
    // a failed load. It keeps no put area, so every character goes through the lock.
    //
    class LockedTextBuf : public std::streambuf
    {
    public:
        std::string take()
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            std::string text;
            text.swap(m_text);
            return text;
        }

    protected:
        int_type overflow(int_type ch) override
        {
            if (!traits_type::eq_int_type(ch, traits_type::eof())) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_text.push_back(traits_type::to_char_type(ch));
            }
            return traits_type::not_eof(ch);
        }

        std::streamsize xsputn(const char_type *s, std::streamsize n) override
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_text.append(s, static_cast<size_t>(n));
            return n;
        }

    private:
        std::mutex m_mutex;
        std::string m_text;
    };

    //
    // The library reports every error on std::cerr, and a large part of this
    // suite drives it into exactly those paths on purpose. Their diagnostics are
    // held back per test and printed only for a test that failed, so a passing
    // run stays readable. --abr_show_stderr prints them for every test.
    //
    class CerrSilencer : public testing::EmptyTestEventListener
    {
    public:
        explicit CerrSilencer(bool alwaysShow)
            : m_alwaysShow(alwaysShow)
        {}

        void OnTestStart(const testing::TestInfo &) override
        {
            m_buffer.take();
            m_saved = std::cerr.rdbuf(&m_buffer);
        }

        void OnTestEnd(const testing::TestInfo &testInfo) override
        {
            if (m_saved) {
                std::cerr.rdbuf(m_saved);
                m_saved = nullptr;
            }

            const std::string text = m_buffer.take();
            if (text.empty()) {
                return;
            }

            if (m_alwaysShow || testInfo.result()->Failed()) {
                std::cout << "--- library diagnostics ---\n" << text
                          << "---------------------------" << std::endl;
            }
        }

    private:
        LockedTextBuf m_buffer;
        std::streambuf *m_saved = nullptr;
        bool m_alwaysShow;
    };
}

int main(int argc, char **argv)
{
    testing::InitGoogleTest(&argc, argv);

    bool showStderr = false;

    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--abr_show_stderr") {
            showStderr = true;
        }
    }

    testing::UnitTest::GetInstance()->listeners().Append(new CerrSilencer(showStderr));

    return RUN_ALL_TESTS();
}
