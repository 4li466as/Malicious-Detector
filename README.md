<div align="center">
  <h1>🛡️ Malicious File Detector</h1>
  <p>A comprehensive C++ Security Analysis Tool featuring a native HTTP Server and TailwindCSS GUI.</p>

  [![Language: C++](https://img.shields.io/badge/Language-C++-blue.svg)]()
  [![Build: Make](https://img.shields.io/badge/Build-Make-green.svg)]()
  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
</div>

---

> [!NOTE]
> **Advanced Architecture**
> This repository demonstrates a highly advanced C++ project. It bypasses standard terminal I/O by spinning up a native multi-threaded socket server on `localhost`, serving a beautiful HTML/JS frontend to the user's browser, and handling asynchronous REST API `POST` requests for file and URL scanning.

## 📖 Table of Contents
- [About the Project](#about-the-project)
- [Key Features](#key-features)
- [Architectural Review & Future Improvements](#architectural-review--future-improvements)
- [Getting Started](#getting-started)
- [License](#license)

## 🕵️‍♂️ About the Project

The **Malicious File Detector** is a full-stack security tool built entirely in C++. It analyzes uploaded files and URLs to determine if they are safe, suspicious, or explicitly malicious.

The backend calculates cryptographic hashes, measures information density (entropy), and extracts strings. It cross-references these findings against two local databases: an extensive 4.5MB MD5 hash blacklist and a known-malicious URL database.

## ✨ Key Features

- **Native HTTP Web Server**: Implements `winsock2.h` to host a local web server, serving an embedded HTML page styled with TailwindCSS.
- **RESTful API**: Exposes `/upload` and `/scan_url` endpoints to handle JSON requests from the frontend asynchronously.
- **Cryptographic Hashing**: Contains a native, from-scratch implementation of the MD5 hashing algorithm to fingerprint files.
- **Shannon Entropy Analysis**: Calculates the entropy (randomness/density) of a file to detect packed, obfuscated, or encrypted payloads commonly used by malware.
- **Static String Extraction**: Parses the raw binary of a file to extract readable ASCII strings, highlighting potentially suspicious commands.
- **Binary Search Tree (BST) Database**: Parses massive text files (`blacklisted_md5hashs.txt`) into memory using custom BST node structures for rapid lookups.

## 🏗️ Architectural Review & Future Improvements

While the current architecture is incredibly impressive for a C++ project, here are some structural considerations for future scalability:

> [!WARNING]
> **BST Degradation Risk**
> The current architecture uses a custom Binary Search Tree (BST) to store the 4.5MB MD5 blacklist. If the `blacklisted_md5hashs.txt` file is pre-sorted alphabetically, inserting elements into a naive BST will cause it to degrade into a linked list ($O(N)$ time complexity), which can cause incredibly slow load times or even a Stack Overflow crash due to deep recursion.
> 
> **Solution:** Upgrading the data structure from a custom BST to a C++ Standard Library Hash Map (`std::unordered_map`) or a self-balancing tree (like a Red-Black Tree via `std::set`) would guarantee rapid $O(1)$ or $O(\log N)$ lookups regardless of how the text file is sorted.

## 🚀 Getting Started

### Prerequisites
You need a C++ compiler (`g++`) on a Windows environment (the code specifically targets Windows Sockets `ws2_32`).

### Build Instructions
Clone the repository and compile using the included `Makefile`:

```bash
git clone https://github.com/your-username/Malicious-File-Detector.git
cd Malicious-File-Detector
make
```

## 🎮 Usage

Run the compiled executable:

```bash
.\SecurityAnalyzer.exe
```

1. The terminal will indicate that the server is listening on `http://127.0.0.1:8080`.
2. Open your web browser and navigate to that URL.
3. Use the beautiful GUI to drag-and-drop files or paste URLs for instant malware analysis!

## 📝 License

Distributed under the MIT License. See `LICENSE` for more information.
