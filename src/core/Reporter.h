// ============================================================================
// MVPALGORITHM - raporlayici (TR+EN metin + JSON + HTML)
// ============================================================================
#pragma once
#include <string>
#include "Analysis.h"

namespace pedetect {

std::string makeTextReport(const AnalysisResult& r);
std::string makeJsonReport(const AnalysisResult& r);
std::string makeHtmlReport(const AnalysisResult& r);   // tek dosyalik HTML rapor
std::string jsonEscape(const std::string& s);

} // namespace pedetect
