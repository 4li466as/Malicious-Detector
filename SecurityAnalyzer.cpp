// --- PREVENT WINDOWS/STD CONFLICTS ---
#define WIN32_LEAN_AND_MEAN
#define _WINSOCK_DEPRECATED_NO_WARNINGS

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cmath>
#include <regex>
#include <thread>
#include <cstring>
#include <map>
#include <cctype>
#include <cstdint>

// Use standard namespace
using namespace std;

// --- CROSS-PLATFORM SOCKET HEADERS ---
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#define INVALID_SOCKET -1
#define SOCKET_ERROR -1
#define closesocket close
typedef int SOCKET;
typedef struct sockaddr_in SOCKADDR_IN;
typedef struct sockaddr SOCKADDR;
#endif

// =========================================================================
// SECTION 1: CUSTOM HTML GUI
// =========================================================================
const string HTML_PART_1 =
"<!DOCTYPE html>"
"<html lang=\"en\">"
"<head>"
"    <meta charset=\"UTF-8\">"
"    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
"    <title>Security Analysis Tool</title>"
"    <script src=\"https://cdn.tailwindcss.com\"></script>"
"    <style>"
"        body { font-family: 'Inter', sans-serif; background-color: #0d1117; }"
"        .container { max-width: 900px; }"
"        .drop-area { border: 3px dashed #30363d; background-color: #161b22; transition: all 0.2s; cursor: pointer; color: #c9d1d9; }"
"        .drop-area:hover, .drop-area.drag-over { border-color: #238636; background-color: #1f6f2f30; }"
"        .verdict-clean { color: #3fb950; }"
"        .verdict-suspicious { color: #d29922; }"
"        .verdict-malicious { color: #f85149; }"
"        .result-box { background-color: #161b22; border: 1px solid #30363d; }"
"        .section-header { color: #58a6ff; }"
"    </style>"
"</head>"
"<body class=\"text-white\">"
"    <div class=\"container mx-auto p-4 md:p-8\">"
"        <h1 class=\"text-3xl md:text-4xl font-bold mb-8 text-center section-header\"> Security Analysis Tool</h1>"
"        <div class=\"bg-gray-800 result-box p-6 rounded-lg shadow-xl mb-10\">"
"            <h2 class=\"text-2xl font-semibold mb-4 section-header\"> URL Security Scanner</h2>"
"            <div class=\"flex flex-col md:flex-row space-y-4 md:space-y-0 md:space-x-4 mb-4\">"
"                <input type=\"text\" id=\"url-input\" placeholder=\"Enter URL (e.g., https://google.com)\" class=\"flex-grow p-3 rounded bg-gray-700 border border-gray-600 focus:ring-blue-500 focus:border-blue-500 text-white\">"
"                <button id=\"analyze-url-button\" class=\"bg-blue-600 hover:bg-blue-700 text-white font-bold py-3 px-6 rounded transition duration-200\">Analyze URL</button>"
"            </div>"
"            <div id=\"url-results\" class=\"result-box p-4 rounded mt-4\">"
"                <p class=\"text-gray-400\">URL Verdict for: <span id=\"url-verdict-domain\" class=\"font-bold text-gray-200\">...</span></p>"
"                <p class=\"text-lg font-mono\"><span id=\"url-verdict-status\" class=\"font-extrabold verdict-clean\">AWAITING INPUT</span></p>"
"                <p id=\"url-verdict-reason\" class=\"text-sm text-gray-500 mt-1\">Ready to scan.</p>"
"            </div>"
"        </div>"
"        <div class=\"bg-gray-800 result-box p-6 rounded-lg shadow-xl\">"
"            <h2 class=\"text-2xl font-semibold mb-4 section-header\"> File Analyzer (C++ Backend)</h2>"
"            <div id=\"drop-area\" class=\"drop-area p-10 text-center rounded-lg mb-4\">"
"                <p class=\"text-lg font-medium\">Drag & Drop a file here, or <span id=\"click-to-upload\" class=\"text-blue-400 underline cursor-pointer\">Click to Upload</span></p>"
"                <p id=\"file-selected\" class=\"text-sm mt-2 text-gray-400\">No file selected.</p>"
"                <input type=\"file\" id=\"file-input\" style=\"display: none;\">"
"            </div>"
"            <button id=\"analyze-file-button\" class=\"w-full bg-green-600 hover:bg-green-700 text-white font-bold py-3 px-6 rounded transition duration-200 hidden\">Run File Analysis</button>"
"            <div id=\"file-report-area\" class=\"result-box p-4 rounded mt-4 hidden\">"
"                <h3 class=\"text-xl font-bold mb-3 text-white\">File Report</h3>"
"                <div class=\"grid grid-cols-2 gap-y-2 gap-x-4 text-sm\">"
"                    <p class=\"text-gray-400\">File Size</p><p id=\"report-size\" class=\"text-white font-medium\">...</p>"
"                    <p class=\"text-gray-400\">File Signature</p><p id=\"report-signature\" class=\"text-white font-medium\">...</p>"
"                    <p class=\"text-gray-400\">MD5 Hash</p><p id=\"report-md5\" class=\"text-white font-medium\">...</p>"
"                    <p class=\"text-gray-400\">Entropy</p><p id=\"report-entropy\" class=\"text-white font-medium\">...</p>"
"                    <p class=\"col-span-2 text-xl font-extrabold mt-3 pt-2 border-t border-gray-700\">Overall File Verdict</p>"
"                    <p id=\"report-verdict\" class=\"col-span-2 text-2xl font-mono verdict-clean\">...</p>"
"                </div>"
"                <div class=\"mt-4 pt-3 border-t border-gray-700\">"
"                    <h4 class=\"text-lg font-semibold text-white mb-2\">Suspicious Strings Found</h4>"
"                    <ul id=\"suspicious-list\" class=\"list-disc list-inside ml-4 text-sm text-yellow-300\"></ul>"
"                    <p id=\"no-strings\" class=\"text-gray-500 text-sm italic\">No suspicious strings detected.</p>"
"                </div>"
"            </div>"
"        </div>"
"    </div>";

const string HTML_PART_2 =
"    <script>"
"        const urlInput = document.getElementById('url-input');"
"        const analyzeUrlButton = document.getElementById('analyze-url-button');"
"        const urlVerdictStatus = document.getElementById('url-verdict-status');"
"        const urlVerdictDomain = document.getElementById('url-verdict-domain');"
"        const urlVerdictReason = document.getElementById('url-verdict-reason');"
"        const dropArea = document.getElementById('drop-area');"
"        const clickToUpload = document.getElementById('click-to-upload');"
"        const fileInput = document.getElementById('file-input');"
"        const fileSelectedText = document.getElementById('file-selected');"
"        const analyzeFileButton = document.getElementById('analyze-file-button');"
"        const reportArea = document.getElementById('file-report-area');"
"        const reportSize = document.getElementById('report-size');"
"        const reportSignature = document.getElementById('report-signature');"
"        const reportMD5 = document.getElementById('report-md5');"
"        const reportEntropy = document.getElementById('report-entropy');"
"        const reportVerdict = document.getElementById('report-verdict');"
"        const suspiciousList = document.getElementById('suspicious-list');"
"        const noStrings = document.getElementById('no-strings');"
"        let uploadedFile = null;"
"        function formatBytes(bytes) { if (bytes === 0) return '0 Bytes'; const k = 1024; const sizes = ['Bytes', 'KB', 'MB', 'GB']; const i = Math.floor(Math.log(bytes) / Math.log(k)); return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]; }"
"        async function simulateUrlAnalysis() {"
"            const rawUrl = urlInput.value.trim();"
"            if (!rawUrl) return;"
"            urlVerdictDomain.textContent = rawUrl;"
"            urlVerdictStatus.textContent = 'SCANNING...';"
"            urlVerdictStatus.className = 'font-extrabold text-lg font-mono verdict-suspicious';"
"            try {"
"                const response = await fetch('/scan_url', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: rawUrl }) });"
"                const data = await response.json();"
"                const fullVerdict = data.url_verdict || 'Error';"
"                let status = 'SAFE', className = 'verdict-clean';"
"                if (fullVerdict.includes('BLACKLISTED')) { status = 'BLACKLISTED'; className = 'verdict-malicious'; }"
"                else if (fullVerdict.includes('SUSPICIOUS')) { status = 'SUSPICIOUS'; className = 'verdict-suspicious'; }"
"                urlVerdictStatus.textContent = status; urlVerdictReason.textContent = fullVerdict; urlVerdictStatus.className = 'font-extrabold text-lg font-mono ' + className;"
"            } catch (e) { urlVerdictStatus.textContent = 'ERROR'; urlVerdictReason.textContent = 'Connection Failed'; urlVerdictStatus.className = 'verdict-malicious'; }"
"        }"
"        analyzeUrlButton.addEventListener('click', simulateUrlAnalysis);"
"        clickToUpload.addEventListener('click', () => fileInput.click());"
"        fileInput.addEventListener('change', (e) => { uploadedFile = e.target.files[0]; if(uploadedFile){ fileSelectedText.textContent = uploadedFile.name; analyzeFileButton.classList.remove('hidden'); reportArea.classList.add('hidden'); } });"
"        ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(e => dropArea.addEventListener(e, (ev) => { ev.preventDefault(); ev.stopPropagation(); }, false));"
"        dropArea.addEventListener('drop', (e) => { uploadedFile = e.dataTransfer.files[0]; if(uploadedFile){ fileSelectedText.textContent = uploadedFile.name; analyzeFileButton.classList.remove('hidden'); reportArea.classList.add('hidden'); } });"
"        analyzeFileButton.addEventListener('click', async () => {"
"            if (!uploadedFile) return alert('Select file first');"
"            analyzeFileButton.textContent = 'Analyzing...'; analyzeFileButton.disabled = true; reportArea.classList.remove('hidden');"
"            const formData = new FormData(); formData.append('file', uploadedFile);"
"            try {"
"                const response = await fetch('/upload', { method: 'POST', body: formData });"
"                const report = await response.json();"
"                if (report.error) throw new Error(report.error);"
"                reportSize.textContent = formatBytes(report.file_size);"
"                reportSignature.textContent = report.file_signature || 'N/A';"
"                reportMD5.textContent = report.md5_hash || 'N/A';"
"                reportEntropy.textContent = (report.entropy || 0).toFixed(4);"
"                reportVerdict.textContent = report.overall_verdict || 'UNKNOWN';"
"                let verdictClass = 'verdict-clean';"
"                if (report.overall_verdict.includes('MALICIOUS')) verdictClass = 'verdict-malicious';"
"                else if (report.overall_verdict.includes('SUSPICIOUS')) verdictClass = 'verdict-suspicious';"
"                reportVerdict.className = 'col-span-2 text-2xl font-mono ' + verdictClass;"
"                suspiciousList.innerHTML = '';"
"                const strings = report.suspicious_strings || [];"
"                if (strings.length > 0) { strings.forEach(s => { const li = document.createElement('li'); li.textContent = s; suspiciousList.appendChild(li); }); noStrings.classList.add('hidden'); }"
"                else { noStrings.classList.remove('hidden'); }"
"            } catch (e) { console.error(e); reportVerdict.textContent = 'NETWORK ERROR: ' + e.message; reportVerdict.className = 'verdict-malicious'; }"
"            analyzeFileButton.textContent = 'Run File Analysis'; analyzeFileButton.disabled = false;"
"        });"
"    </script>"
"</body></html>";

const string HTML_CONTENT = HTML_PART_1 + HTML_PART_2;

// =========================================================================
// SECTION 2: CORE ANALYSIS LOGIC
// =========================================================================

struct StringNode { string data; StringNode* next; StringNode(const string& s) :data(s), next(nullptr) {} };
struct HashNode { string hash; HashNode* left, * right; HashNode(const string& h) :hash(h), left(nullptr), right(nullptr) {} };
struct BlacklistNode { string domain; BlacklistNode* left, * right; BlacklistNode(const string& d) :domain(d), left(nullptr), right(nullptr) {} };
struct TLDNode { string tld; bool is_risky; vector<TLDNode*> children; TLDNode(const string& t, bool r = false) :tld(t), is_risky(r) {} };

struct AnalysisReport {
    string filename;
    long long fileSize = 0;
    string fileSignature = "Unknown";
    string md5Hash = "";
    double entropy = 0.0;
    bool hasHighEntropy = false;
    vector<string> suspiciousStrings;
    string overallVerdict = "SAFE";
};

// --- REAL MD5 IMPLEMENTATION ---
string calculateRealMD5(const vector<unsigned char>& fileData) {
    // Constants for MD5
    const uint32_t S11 = 7, S12 = 12, S13 = 17, S14 = 22;
    const uint32_t S21 = 5, S22 = 9, S23 = 14, S24 = 20;
    const uint32_t S31 = 4, S32 = 11, S33 = 16, S34 = 23;
    const uint32_t S41 = 6, S42 = 10, S43 = 15, S44 = 21;

    uint32_t state[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };

    // Prepare padding
    vector<uint8_t> buffer;
    buffer.reserve(fileData.size() + 64);
    for (auto b : fileData) buffer.push_back(b);

    uint64_t bitLen = fileData.size() * 8;
    buffer.push_back(0x80);
    while ((buffer.size() % 64) != 56) buffer.push_back(0);

    // Append length (little endian)
    for (int i = 0; i < 8; ++i) buffer.push_back((bitLen >> (i * 8)) & 0xFF);

    // Process 64-byte chunks
    for (size_t i = 0; i < buffer.size(); i += 64) {
        uint32_t x[16];
        for (int j = 0; j < 16; ++j) {
            x[j] = buffer[i + j * 4] | (buffer[i + j * 4 + 1] << 8) |
                (buffer[i + j * 4 + 2] << 16) | (buffer[i + j * 4 + 3] << 24);
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];

        auto F = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); };
        auto G = [](uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); };
        auto H = [](uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; };
        auto I = [](uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); };

        auto ROTATE_LEFT = [](uint32_t x, uint32_t n) { return (x << n) | (x >> (32 - n)); };

        auto FF = [&](uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
            a = ROTATE_LEFT(a + F(b, c, d) + x + ac, s) + b;
            };
        auto GG = [&](uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
            a = ROTATE_LEFT(a + G(b, c, d) + x + ac, s) + b;
            };
        auto HH = [&](uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
            a = ROTATE_LEFT(a + H(b, c, d) + x + ac, s) + b;
            };
        auto II = [&](uint32_t& a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
            a = ROTATE_LEFT(a + I(b, c, d) + x + ac, s) + b;
            };

        FF(a, b, c, d, x[0], S11, 0xd76aa478); FF(d, a, b, c, x[1], S12, 0xe8c7b756);
        FF(c, d, a, b, x[2], S13, 0x242070db); FF(b, c, d, a, x[3], S14, 0xc1bdceee);
        FF(a, b, c, d, x[4], S11, 0xf57c0faf); FF(d, a, b, c, x[5], S12, 0x4787c62a);
        FF(c, d, a, b, x[6], S13, 0xa8304613); FF(b, c, d, a, x[7], S14, 0xfd469501);
        FF(a, b, c, d, x[8], S11, 0x698098d8); FF(d, a, b, c, x[9], S12, 0x8b44f7af);
        FF(c, d, a, b, x[10], S13, 0xffff5bb1); FF(b, c, d, a, x[11], S14, 0x895cd7be);
        FF(a, b, c, d, x[12], S11, 0x6b901122); FF(d, a, b, c, x[13], S12, 0xfd987193);
        FF(c, d, a, b, x[14], S13, 0xa679438e); FF(b, c, d, a, x[15], S14, 0x49b40821);

        GG(a, b, c, d, x[1], S21, 0xf61e2562); GG(d, a, b, c, x[6], S22, 0xc040b340);
        GG(c, d, a, b, x[11], S23, 0x265e5a51); GG(b, c, d, a, x[0], S24, 0xe9b6c7aa);
        GG(a, b, c, d, x[5], S21, 0xd62f105d); GG(d, a, b, c, x[10], S22, 0x02441453);
        GG(c, d, a, b, x[15], S23, 0xd8a1e681); GG(b, c, d, a, x[4], S24, 0xe7d3fbc8);
        GG(a, b, c, d, x[9], S21, 0x21e1cde6); GG(d, a, b, c, x[14], S22, 0xc33707d6);
        GG(c, d, a, b, x[3], S23, 0xf4d50d87); GG(b, c, d, a, x[8], S24, 0x455a14ed);
        GG(a, b, c, d, x[13], S21, 0xa9e3e905); GG(d, a, b, c, x[2], S22, 0xfcefa3f8);
        GG(c, d, a, b, x[7], S23, 0x676f02d9); GG(b, c, d, a, x[12], S24, 0x8d2a4c8a);

        HH(a, b, c, d, x[5], S31, 0xfffa3942); HH(d, a, b, c, x[8], S32, 0x8771f681);
        HH(c, d, a, b, x[11], S33, 0x6d9d6122); HH(b, c, d, a, x[14], S34, 0xfde5380c);
        HH(a, b, c, d, x[1], S31, 0xa4beea44); HH(d, a, b, c, x[4], S32, 0x4bdecfa9);
        HH(c, d, a, b, x[7], S33, 0xf6bb4b60); HH(b, c, d, a, x[10], S34, 0xbebfbc70);
        HH(a, b, c, d, x[13], S31, 0x289b7ec6); HH(d, a, b, c, x[0], S32, 0xeaa127fa);
        HH(c, d, a, b, x[3], S33, 0xd4ef3085); HH(b, c, d, a, x[6], S34, 0x04881d05);
        HH(a, b, c, d, x[9], S31, 0xd9d4d039); HH(d, a, b, c, x[12], S32, 0xe6db99e5);
        HH(c, d, a, b, x[15], S33, 0x1fa27cf8); HH(b, c, d, a, x[2], S34, 0xc4ac5665);

        II(a, b, c, d, x[0], S41, 0xf4292244); II(d, a, b, c, x[7], S42, 0x432aff97);
        II(c, d, a, b, x[14], S43, 0xab9423a7); II(b, c, d, a, x[5], S44, 0xfc93a039);
        II(a, b, c, d, x[12], S41, 0x655b59c3); II(d, a, b, c, x[3], S42, 0x8f0ccc92);
        II(c, d, a, b, x[10], S43, 0xffeff47d); II(b, c, d, a, x[1], S44, 0x85845dd1);
        II(a, b, c, d, x[8], S41, 0x6fa87e4f); II(d, a, b, c, x[15], S42, 0xfe2ce6e0);
        II(c, d, a, b, x[6], S43, 0xa3014314); II(b, c, d, a, x[13], S44, 0x4e0811a1);
        II(a, b, c, d, x[4], S41, 0xf7537e82); II(d, a, b, c, x[11], S42, 0xbd3af235);
        II(c, d, a, b, x[2], S43, 0x2ad7d2bb); II(b, c, d, a, x[9], S44, 0xeb86d391);

        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    }

    stringstream ss;
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 4; ++j) {
            ss << hex << setw(2) << setfill('0') << ((state[i] >> (j * 8)) & 0xFF);
        }
    }
    return ss.str();
}

class FileAnalyzer {
    HashNode* blacklistRoot;

    void insertHash(HashNode*& root, const string& hash) {
        if (!root) { root = new HashNode(hash); return; }
        if (hash < root->hash) insertHash(root->left, hash);
        else if (hash > root->hash) insertHash(root->right, hash);
    }

    bool searchHash(HashNode* root, const string& hash) {
        if (!root) return false;
        if (hash == root->hash) return true;
        return (hash < root->hash) ? searchHash(root->left, hash) : searchHash(root->right, hash);
    }

    // Helper: Signature Check
    string checkFileSignature(const vector<unsigned char>& fileData) {
        if (fileData.size() >= 2 && fileData[0] == 'M' && fileData[1] == 'Z') return "Executable (EXE/DLL)";
        if (fileData.size() >= 4 && fileData[0] == '%' && fileData[1] == 'P' && fileData[2] == 'D' && fileData[3] == 'F') return "PDF Document";
        if (fileData.size() >= 3 && fileData[0] == 0xFF && fileData[1] == 0xD8 && fileData[2] == 0xFF) return "JPEG Image";
        return "Unknown/Data";
    }

    // Helper: Entropy Check
    double calculateEntropy(const vector<unsigned char>& fileData) {
        long long counts[256] = { 0 };
        for (unsigned char b : fileData) counts[b]++;
        double entropy = 0.0;
        if (fileData.size() > 0) {
            for (int i = 0; i < 256; i++) {
                if (counts[i] > 0) {
                    double p = (double)counts[i] / fileData.size();
                    entropy -= p * log2(p);
                }
            }
        }
        return entropy;
    }

    // Helper: Suspicious Strings
    vector<string> searchSuspiciousStrings(const vector<unsigned char>& fileData) {
        string sData(fileData.begin(), fileData.end());
        vector<string> targets = { "powershell", "cmd.exe", "eval(", "base64_decode", "EICAR Test File Signature" };
        vector<string> found;
        for (auto& t : targets) {
            if (sData.find(t) != string::npos) found.push_back(t);
        }
        return found;
    }

public:
    FileAnalyzer(const string& blacklistFile) : blacklistRoot(nullptr) {
        ifstream file(blacklistFile);
        string line;
        if (file.is_open()) {
            while (getline(file, line)) {
                line.erase(remove(line.begin(), line.end(), '\r'), line.end());
                line.erase(remove(line.begin(), line.end(), '\n'), line.end());
                // Basic check to ensure it looks like an MD5 (32 chars)
                if (!line.empty() && line.length() == 32) insertHash(blacklistRoot, line);
            }
        }
    }

    AnalysisReport analyze(const string& filename, const vector<unsigned char>& data) {
        AnalysisReport report;
        report.filename = filename;
        report.fileSize = data.size();

        // 1. Signature Check
        report.fileSignature = checkFileSignature(data);

        // 2. Entropy Check
        report.entropy = calculateEntropy(data);
        report.hasHighEntropy = report.entropy > 7.0;

        // 3. Suspicious Strings Check
        report.suspiciousStrings = searchSuspiciousStrings(data);

        // 4. MD5 Check (FULL IMPLEMENTATION)
        report.md5Hash = calculateRealMD5(data);
        if (searchHash(blacklistRoot, report.md5Hash)) {
            report.overallVerdict = "MALICIOUS (Known Bad Hash)";
            return report;
        }

        // 5. Scoring Logic (Same as original FileAnalyzer.cpp)
        int suspicionScore = 0;
        bool eicarFound = false;
        for (const auto& s : report.suspiciousStrings) {
            if (s == "EICAR Test File Signature") eicarFound = true;
        }

        if (eicarFound) suspicionScore += 5;
        if (report.fileSignature.find("Executable") != string::npos) suspicionScore += 2;
        if (report.fileSignature.find("PDF") != string::npos) suspicionScore += 1;
        if (report.hasHighEntropy) suspicionScore += 3;

        for (const auto& str : report.suspiciousStrings) {
            if (str != "EICAR Test File Signature") suspicionScore += 1;
        }

        if (suspicionScore >= 5) report.overallVerdict = "MALICIOUS (Score: " + to_string(suspicionScore) + ")";
        else if (suspicionScore >= 3) report.overallVerdict = "SUSPICIOUS (Score: " + to_string(suspicionScore) + ")";
        else report.overallVerdict = "CLEAN";

        return report;
    }
};

class UrlScanner {
    BlacklistNode* blacklistRoot;
    TLDNode* tldRoot;

    void insertDomain(BlacklistNode*& root, const string& d) {
        if (!root) { root = new BlacklistNode(d); return; }
        if (d < root->domain) insertDomain(root->left, d);
        else if (d > root->domain) insertDomain(root->right, d);
    }

    bool searchDomain(BlacklistNode* root, const string& d) {
        if (!root) return false;
        if (d == root->domain) return true;
        return (d < root->domain) ? searchDomain(root->left, d) : searchDomain(root->right, d);
    }

    // Helper: Parse Domain
    string getDomain(string url) {
        size_t p = url.find("://");
        if (p != string::npos) url = url.substr(p + 3);
        p = url.find('/');
        if (p != string::npos) url = url.substr(0, p);
        if (url.substr(0, 4) == "www.") url = url.substr(4);
        return url;
    }

    // Helper: Check Phishing Patterns
    bool checkPhishingPatterns(const string& url) const {
        vector<string> patterns = {
            "verify", "login", "secure", "update", "account", "banking", "signin"
        };
        string lowerUrl = url;
        transform(lowerUrl.begin(), lowerUrl.end(), lowerUrl.begin(), ::tolower);

        int count = 0;
        for (const auto& pat : patterns) {
            if (lowerUrl.find(pat) != string::npos) count++;
        }
        if (count >= 2) return true;

        int hyphens = 0;
        for (char c : lowerUrl) if (c == '-') hyphens++;
        if (hyphens > 3) return true;

        return false;
    }

    // Helper: Check Suspicious TLD
    bool checkSuspiciousTLD(const string& domain) const {
        size_t lastDot = domain.find_last_of('.');
        if (lastDot != string::npos) {
            string tld = domain.substr(lastDot);
            if (tldRoot == nullptr) return false;
            for (const auto& node : tldRoot->children) {
                if (node->tld == tld && node->is_risky) return true;
            }
        }
        return false;
    }

    // Helper: Check IP Address
    bool checkIPAddressInDomain(const string& domain) const {
        regex ip_regex("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$");
        return regex_match(domain, ip_regex);
    }

public:
    UrlScanner(const string& file) : blacklistRoot(nullptr) {
        ifstream f(file);
        string line;
        if (f.is_open()) {
            while (getline(f, line)) {
                line.erase(remove(line.begin(), line.end(), '\r'), line.end());
                line.erase(remove(line.begin(), line.end(), '\n'), line.end());
                if (line.empty() || line[0] == '#') continue;
                insertDomain(blacklistRoot, line);
            }
        }
        tldRoot = new TLDNode("ROOT");
        tldRoot->children.push_back(new TLDNode(".xyz", true));
        tldRoot->children.push_back(new TLDNode(".tk", true));
        tldRoot->children.push_back(new TLDNode(".top", true));
        tldRoot->children.push_back(new TLDNode(".info", true));
        tldRoot->children.push_back(new TLDNode(".gq", true));
    }

    string scan(const string& url) {
        if (url.empty()) return "Error: URL is empty.";
        string domain = getDomain(url);

        // 1. Blacklist
        if (searchDomain(blacklistRoot, domain)) return "BLACKLISTED: Found in local database. NOT SAFE.";

        // 2. IP Check
        if (checkIPAddressInDomain(domain)) return "SUSPICIOUS: Using raw IP address instead of domain. NOT SAFE.";

        // 3. Phishing Patterns
        if (checkPhishingPatterns(url)) return "SUSPICIOUS: URL contains phishing keywords or patterns.";

        // 4. TLD Check
        if (checkSuspiciousTLD(domain)) return "SUSPICIOUS: Domain uses a high-risk Top Level Domain.";

        return "CLEAN: No obvious threats found.";
    }
};

// =========================================================================
// SECTION 3: HTTP SERVER
// =========================================================================

FileAnalyzer* g_fileAnalyzer = nullptr;
UrlScanner* g_urlScanner = nullptr;

string jsonEscape(const string& s) {
    string out;
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += " ";
        else if (c == '\r') out += "";
        else out += c;
    }
    return out;
}

struct FileUpload { string filename; vector<unsigned char> content; };

FileUpload parseMultipart(const string& body, const string& boundary) {
    FileUpload result;
    string dashBoundary = "--" + boundary;
    size_t startPos = body.find(dashBoundary);
    if (startPos == string::npos) return result;
    size_t headerEnd = body.find("\r\n\r\n", startPos);
    if (headerEnd == string::npos) return result;
    string headers = body.substr(startPos, headerEnd - startPos);
    size_t namePos = headers.find("filename=\"");
    if (namePos != string::npos) {
        namePos += 10;
        size_t endName = headers.find("\"", namePos);
        result.filename = headers.substr(namePos, endName - namePos);
    }
    size_t dataStart = headerEnd + 4;
    size_t dataEnd = body.find(dashBoundary, dataStart);
    if (dataEnd == string::npos) return result;
    if (body[dataEnd - 2] == '\r' && body[dataEnd - 1] == '\n') dataEnd -= 2;
    string rawData = body.substr(dataStart, dataEnd - dataStart);
    result.content.assign(rawData.begin(), rawData.end());
    return result;
}

void handleClient(SOCKET clientSocket) {
    // Increase buffer to handle large headers if needed
    const int BUF_SIZE = 1024 * 1024; // 1MB buffer
    char* buffer = new char[BUF_SIZE];

    // --- STEP 1: READ UNTIL HEADERS ARE COMPLETE ---
    string request;
    int totalBytesRead = 0;
    while (true) {
        int bytes = recv(clientSocket, buffer, BUF_SIZE, 0);
        if (bytes <= 0) {
            closesocket(clientSocket); delete[] buffer; return;
        }
        request.append(buffer, bytes);
        if (request.find("\r\n\r\n") != string::npos) break;
    }

    // --- STEP 2: PARSE CONTENT-LENGTH & READ BODY ---
    size_t clPos = request.find("Content-Length: ");
    if (clPos != string::npos) {
        size_t valStart = clPos + 16;
        size_t valEnd = request.find("\r\n", valStart);
        int contentLength = stoi(request.substr(valStart, valEnd - valStart));

        size_t headerEnd = request.find("\r\n\r\n") + 4;
        int bodyReceived = request.size() - headerEnd;

        while (bodyReceived < contentLength) {
            int bytes = recv(clientSocket, buffer, BUF_SIZE, 0);
            if (bytes <= 0) break;
            request.append(buffer, bytes);
            bodyReceived += bytes;
        }
    }

    string response;

    // --- ROUTING ---
    if (request.find("GET / HTTP") != string::npos) {
        response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
            + to_string(HTML_CONTENT.size()) + "\r\n\r\n" + HTML_CONTENT;
    }
    else if (request.find("POST /scan_url") != string::npos) {
        size_t bodyPos = request.find("\r\n\r\n");
        string body = (bodyPos != string::npos) ? request.substr(bodyPos + 4) : "";
        size_t urlKey = body.find("\"url\"");
        string urlVal = "";
        if (urlKey != string::npos) {
            size_t start = body.find(":", urlKey) + 1;
            while (start < body.size() && (body[start] == ' ' || body[start] == '"')) start++;
            size_t end = body.find("\"", start);
            urlVal = body.substr(start, end - start);
        }
        string verdict = g_urlScanner ? g_urlScanner->scan(urlVal) : "Scanner Error";
        string json = "{ \"url_verdict\": \"" + jsonEscape(verdict) + "\" }";
        response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + json;
    }
    else if (request.find("POST /upload") != string::npos) {
        size_t cTypePos = request.find("Content-Type: multipart/form-data; boundary=");
        string boundary = "";
        if (cTypePos != string::npos) {
            size_t start = cTypePos + 44;
            size_t end = request.find("\r\n", start);
            boundary = request.substr(start, end - start);
        }
        FileUpload upload = parseMultipart(request, boundary);
        if (upload.content.empty()) {
            response = "HTTP/1.1 400 Bad Request\r\n\r\n{\"error\": \"Parse failed or empty file\"}";
        }
        else {
            AnalysisReport report = g_fileAnalyzer->analyze(upload.filename, upload.content);
            stringstream json;
            json << "{"
                << "\"filename\": \"" << jsonEscape(report.filename) << "\","
                << "\"file_size\": " << report.fileSize << ","
                << "\"file_signature\": \"" << jsonEscape(report.fileSignature) << "\","
                << "\"md5_hash\": \"" << report.md5Hash << "\","
                << "\"entropy\": " << report.entropy << ","
                << "\"overall_verdict\": \"" << report.overallVerdict << "\","
                << "\"suspicious_strings\": [";
            for (size_t i = 0; i < report.suspiciousStrings.size(); ++i) {
                json << "\"" << jsonEscape(report.suspiciousStrings[i]) << "\"" << (i < report.suspiciousStrings.size() - 1 ? "," : "");
            }
            json << "]}";
            response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + json.str();
        }
    }
    else {
        response = "HTTP/1.1 404 Not Found\r\n\r\n";
    }

    send(clientSocket, response.c_str(), (int)response.size(), 0);
    closesocket(clientSocket);
    delete[] buffer;
}

int main() {
    cout << "--- SECURITY TOOL SERVER STARTING ---" << endl;
    g_fileAnalyzer = new FileAnalyzer("blacklisted_md5hashs.txt");
    g_urlScanner = new UrlScanner("blacklisted_urls.txt");

#ifdef _WIN32
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif

    SOCKET serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    SOCKADDR_IN serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    serverAddr.sin_port = htons(8080);

    if (::bind(serverSocket, (SOCKADDR*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
        cout << "[*] Server running on http://localhost:8080" << endl;
        return 1;
    }

    if (listen(serverSocket, 10) == SOCKET_ERROR) {
        cerr << "Listen failed." << endl;
        return 1;
    }

    cout << "[*] Server running on http://localhost:8080" << endl;

    while (true) {
        SOCKET clientSocket = accept(serverSocket, nullptr, nullptr);
        if (clientSocket != INVALID_SOCKET) {
            thread(handleClient, clientSocket).detach();
        }
    }
    return 0;
}
