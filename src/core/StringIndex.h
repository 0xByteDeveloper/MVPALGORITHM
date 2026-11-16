// ============================================================================
// MVPALGORITHM - StringIndex (dize tarayici index; CompilerDetect + PackerDetect ortak)
// ============================================================================
#pragma once
#include <string>
#include <vector>
#include <cctype>

namespace pedetect {

struct StringIndex {
    std::vector<std::string> raw;      // orijinal
    std::vector<std::string> lower;    // kucuk harf
    void add(const std::string& s) {
        if (raw.size() >= 100000) return;
        raw.push_back(s);
        lower.push_back(toLower(s));
    }
    bool anyContains(const std::string& needleLower) const {
        for (const auto& s : lower) if (s.find(needleLower) != std::string::npos) return true;
        return false;
    }
    std::string firstContaining(const std::string& needleLower) const {
        for (size_t i = 0; i < lower.size(); ++i)
            if (lower[i].find(needleLower) != std::string::npos) return raw[i];
        return "";
    }
    static std::string toLower(std::string s) {
        for (auto& c : s) if (c >= 'A' && c <= 'Z') c += 32;
        return s;
    }
    // "needle"den sonra gelen sayi benzeri tokeni dondurur: "version 3.2.2"
    std::string tokenAfter(const std::string& needleLower) const {
        for (size_t i = 0; i < lower.size(); ++i) {
            size_t p = lower[i].find(needleLower);
            if (p == std::string::npos) continue;
            const std::string& s = raw[i];
            size_t q = p + needleLower.size();
            while (q < s.size() && !isalnum((unsigned char)s[q])) ++q;
            size_t a = q;
            while (a < s.size() && (isalnum((unsigned char)s[a]) || s[a] == '.')) ++a;
            if (a > q) return s.substr(q, a - q);
        }
        return "";
    }
};

} // namespace pedetect
