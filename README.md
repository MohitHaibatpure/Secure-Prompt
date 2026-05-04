# 🛡️ SecurePrompt

**SecurePrompt** is a privacy-first browser extension designed to protect your sensitive information before it ever leaves your device. It scans your AI chatbot prompts (ChatGPT, Claude, Gemini) and file uploads for Personally Identifiable Information (PII), API keys, and corporate secrets, allowing you to redact them on-the-fly.

## ✨ Features

- **🔍 Real-time Detection**: Automatically scans prompts for over 20+ types of sensitive data.
- **📂 Deep File Scanning**: Extracts text and metadata from **PDF, DOCX, CSV, JSON, TXT**, and more.
- **🔒 100% On-Device**: All scanning and redaction happen locally in your browser. Your data is never sent to our servers.
- **🚫 Selective Redaction**: Choose exactly what to hide or mask before hitting send.
- **🏢 Corporate Safety**: Detects document classification tags (e.g., "Confidential", "Internal Only") and strips PDF metadata.
- **📊 Risk Scoring**: Provides an instant privacy risk assessment of your input.

## 🛠️ Supported Data Types

- **Personal Info**: Names, Emails, Phone Numbers, Physical Addresses, SSN, DOB.
- **Financials**: Credit Card Numbers (with Luhn validation).
- **Credentials**: AWS Keys, GitHub Tokens, Google API Keys, Stripe Keys, JWTs, Passwords.
- **Identifiers**: Aadhaar (India), PAN Card (India).
- **Technical**: IP Addresses, Database Connection Strings, Bearer Tokens.

## 🚀 Getting Started

### Installation (Local/Developer Mode)

Since this extension is currently in development:

1. **Clone the repository**:
   ```bash
   git clone https://github.com/MohitHaibatpure/Secure-Prompt.git
   ```
2. **Open your browser's extension page**:
   - Chrome: `chrome://extensions/`
   - Edge: `edge://extensions/`
3. **Enable "Developer mode"** (usually a toggle in the top right).
4. **Click "Load unpacked"** and select the folder where you cloned this repository.

### Usage

1. Navigate to [ChatGPT](https://chatgpt.com), [Claude](https://claude.ai), or [Gemini](https://gemini.google.com).
2. Start typing a prompt or attach a file.
3. If sensitive data is detected, a **SecurePrompt** modal will appear showing the risks.
4. Review the findings and click **"Redact & Send"** to automatically sanitize your input before it's submitted.

## 🏗️ Architecture

- **`manifest.json`**: Extension configuration and permissions.
- **`pii-detector.js`**: The core logic engine using optimized regex patterns.
- **`file-scanner.js`**: Handles text extraction and metadata stripping for various file formats.
- **`content.js`**: Injected script that bridges the detection engine with the chatbot's UI.
- **`modal.js` & `modal.css`**: The interactive UI for reviewing and redacting data.
- **`libs/`**: Bundled libraries for PDF processing (`pdf.js`, `pdf-lib`) and ZIP handling (`jszip`).

## 🛡️ Privacy Policy

SecurePrompt is built on the principle of **Zero Trust**. 
- **No Data Collection**: We do not collect, store, or transmit any of your prompt data.
- **No Analytics**: No tracking scripts or third-party cookies.
- **No Cloud Dependencies**: All logic is bundled within the extension.

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
