/**
 * SecurePrompt — File Scanner
 * Extracts text from PDF, DOCX, CSV, JSON, TXT files and scans for PII.
 * Uses PDF.js for PDFs, JSZip for DOCX, Canvas API for image metadata.
 */

const FileScanner = (() => {
  let pdfLib = null;
  let jsZip = null;

  /**
   * Lazily load PDF.js library.
   */
  async function loadPDFLib() {
    if (pdfLib) return pdfLib;
    try {
      const workerUrl = chrome.runtime.getURL('libs/pdf.worker.min.mjs');
      const pdfUrl = chrome.runtime.getURL('libs/pdf.min.mjs');
      pdfLib = await import(pdfUrl);
      pdfLib.GlobalWorkerOptions.workerSrc = workerUrl;
      return pdfLib;
    } catch (e) {
      console.warn('[SecurePrompt] PDF.js not available:', e.message);
      return null;
    }
  }

  /**
   * Lazily load JSZip library.
   */
  async function loadJSZip() {
    if (jsZip) return jsZip;
    try {
      // JSZip is loaded as a content script, should be on window
      if (typeof window.JSZip !== 'undefined') {
        jsZip = window.JSZip;
        return jsZip;
      }
      return null;
    } catch (e) {
      console.warn('[SecurePrompt] JSZip not available:', e.message);
      return null;
    }
  }

  /**
   * Read a File as ArrayBuffer.
   */
  function readAsArrayBuffer(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error);
      reader.readAsArrayBuffer(file);
    });
  }

  /**
   * Read a File as text.
   */
  function readAsText(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error);
      reader.readAsText(file);
    });
  }

  /**
   * Read a File as Data URL.
   */
  function readAsDataURL(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(file);
    });
  }

  /**
   * Extract text from a PDF file.
   */
  async function extractPDFText(file) {
    const lib = await loadPDFLib();
    if (!lib) {
      return { text: '', error: 'PDF.js library not available', partial: true };
    }

    try {
      const arrayBuffer = await readAsArrayBuffer(file);
      const pdf = await lib.getDocument({ data: arrayBuffer }).promise;
      const textParts = [];

      for (let i = 1; i <= pdf.numPages; i++) {
        const page = await pdf.getPage(i);
        const content = await page.getTextContent();
        const pageText = content.items.map(item => item.str + (item.hasEOL ? '\n' : ' ')).join('').replace(/ \n/g, '\n');
        textParts.push(pageText);
      }

      return { text: textParts.join('\n'), error: null, partial: false };
    } catch (e) {
      return { text: '', error: `PDF extraction failed: ${e.message}`, partial: true };
    }
  }

  /**
   * Extract and analyze PDF metadata for sensitive corporate information.
   * Detects: Author, Company, Classification tags (Confidential, Private, etc.)
   */
  async function extractPDFMetadata(file) {
    const metadataFindings = [];
    const metadataFields = {};

    try {
      // Use pdf-lib to read metadata (it can parse existing PDFs)
      if (!window.PDFLib) {
        return { findings: [], fields: {}, error: 'pdf-lib not available' };
      }

      const arrayBuffer = await readAsArrayBuffer(file);
      const pdfDoc = await window.PDFLib.PDFDocument.load(arrayBuffer, {
        updateMetadata: false
      });

      // Read standard metadata fields
      metadataFields.title = pdfDoc.getTitle() || '';
      metadataFields.author = pdfDoc.getAuthor() || '';
      metadataFields.subject = pdfDoc.getSubject() || '';
      metadataFields.keywords = (pdfDoc.getKeywords() || '');
      metadataFields.creator = pdfDoc.getCreator() || '';
      metadataFields.producer = pdfDoc.getProducer() || '';

      // Corporate classification keywords to detect
      const classificationKeywords = [
        'confidential', 'private', 'internal', 'restricted', 'secret',
        'top secret', 'classified', 'sensitive', 'proprietary',
        'not for distribution', 'do not share', 'internal only',
        'company confidential', 'trade secret', 'privileged',
        'under nda', 'nda', 'for internal use only', 'draft',
        'strictly confidential', 'protected', 'controlled'
      ];

      // Check each metadata field
      const fieldsToCheck = [
        { key: 'title', label: 'Document Title', value: metadataFields.title },
        { key: 'author', label: 'Author Name', value: metadataFields.author },
        { key: 'subject', label: 'Subject', value: metadataFields.subject },
        { key: 'keywords', label: 'Keywords', value: metadataFields.keywords },
        { key: 'creator', label: 'Creator Software', value: metadataFields.creator },
        { key: 'producer', label: 'Producer', value: metadataFields.producer }
      ];

      for (const field of fieldsToCheck) {
        if (!field.value || field.value.trim() === '') continue;

        const lowerVal = field.value.toLowerCase();

        // Check for classification keywords
        for (const keyword of classificationKeywords) {
          if (lowerVal.includes(keyword)) {
            metadataFindings.push({
              type: 'PDF_CLASSIFICATION',
              label: `Corporate Classification (${field.label})`,
              icon: '🏢',
              severity: 1.0,
              value: `${field.label}: "${field.value}" [contains: ${keyword.toUpperCase()}]`,
              masked: `${field.label}: ●●●●● [${keyword.toUpperCase()}]`,
              metaKey: field.key
            });
            break; // One finding per field is enough
          }
        }

        // Flag non-empty Author/Title/Subject as identity-leaking metadata
        if (['author', 'title', 'subject'].includes(field.key)) {
          // Skip if already flagged as classification
          const alreadyFlagged = metadataFindings.some(f => f.metaKey === field.key);
          if (!alreadyFlagged && field.value.trim().length > 0) {
            metadataFindings.push({
              type: 'PDF_METADATA',
              label: `PDF Metadata (${field.label})`,
              icon: '📋',
              severity: 0.4,
              value: `${field.label}: "${field.value}"`,
              masked: `${field.label}: ●●●●●●●●`,
              metaKey: field.key
            });
          }
        }

        // Also scan metadata values for PII (email in author, etc.)
        if (window.PIIDetector) {
          const piiInMeta = window.PIIDetector.scan(field.value);
          for (const pii of piiInMeta) {
            metadataFindings.push({
              ...pii,
              label: `${pii.label} (in ${field.label})`,
              metaKey: field.key
            });
          }
        }
      }

      return { findings: metadataFindings, fields: metadataFields, error: null };
    } catch (e) {
      console.warn('[SecurePrompt] PDF metadata extraction failed:', e);
      return { findings: [], fields: metadataFields, error: e.message };
    }
  }

  /**
   * Strip all metadata from a PDF using pdf-lib.
   */
  async function stripPDFMetadata(pdfDoc) {
    try {
      pdfDoc.setTitle('');
      pdfDoc.setAuthor('');
      pdfDoc.setSubject('');
      pdfDoc.setKeywords([]);
      pdfDoc.setCreator('SecurePrompt');
      pdfDoc.setProducer('SecurePrompt — Metadata Stripped');
    } catch (e) {
      console.warn('[SecurePrompt] Metadata stripping partial failure:', e);
    }
  }

  /**
   * Extract text from a DOCX file.
   */
  async function extractDOCXText(file) {
    const JSZipLib = await loadJSZip();
    if (!JSZipLib) {
      // Fallback: try reading as text
      try {
        const text = await readAsText(file);
        return { text, error: null, partial: true };
      } catch (e) {
        return { text: '', error: 'JSZip library not available', partial: true };
      }
    }

    try {
      const arrayBuffer = await readAsArrayBuffer(file);
      const zip = await JSZipLib.loadAsync(arrayBuffer);
      const docXml = await zip.file('word/document.xml')?.async('text');

      if (!docXml) {
        return { text: '', error: 'No document.xml found in DOCX', partial: true };
      }

      // Parse XML and extract text
      const parser = new DOMParser();
      const xmlDoc = parser.parseFromString(docXml, 'application/xml');

      // Extract text by Paragraphs (<w:p>) to preserve structure
      const pNodes = xmlDoc.getElementsByTagNameNS(
        'http://schemas.openxmlformats.org/wordprocessingml/2006/main',
        'p'
      );

      const texts = [];
      for (const p of pNodes) {
        let pText = '';
        const tNodes = p.getElementsByTagNameNS(
          'http://schemas.openxmlformats.org/wordprocessingml/2006/main',
          't'
        );
        for (const t of tNodes) {
          pText += t.textContent;
        }
        if (pText.trim()) texts.push(pText);
      }

      return { text: texts.join('\n'), error: null, partial: false };
    } catch (e) {
      return { text: '', error: `DOCX extraction failed: ${e.message}`, partial: true };
    }
  }


  /**
   * Scan a file for PII.
   * @param {File} file
   * @returns {Promise<{filename: string, type: string, findings: Array, warnings: Array, error: string|null}>}
   */
  async function scanFile(file) {
    const result = {
      filename: file.name,
      fileType: file.type,
      fileSize: file.size,
      findings: [],
      warnings: [],
      error: null
    };

    const ext = file.name.split('.').pop()?.toLowerCase();
    const mimeType = file.type.toLowerCase();

    try {
      // ── PDF ──
      if (ext === 'pdf' || mimeType === 'application/pdf') {
        const extracted = await extractPDFText(file);
        if (extracted.error) {
          result.warnings.push({ source: 'extraction', message: extracted.error, findings: [] });
        }
        if (extracted.text) {
          result.findings = window.PIIDetector ? window.PIIDetector.scan(extracted.text) : [];
        }
        if (extracted.partial) {
          result.warnings.push({
            source: 'partial',
            message: 'PDF text extraction may be incomplete. Review the document for additional sensitive content.',
            findings: []
          });
        }

        // ── Metadata Scan ──
        const metaResult = await extractPDFMetadata(file);
        if (metaResult.findings.length > 0) {
          result.findings.push(...metaResult.findings);

          // Check for corporate classification tags specifically
          const classificationFindings = metaResult.findings.filter(f => f.type === 'PDF_CLASSIFICATION');
          if (classificationFindings.length > 0) {
            const tags = classificationFindings.map(f => f.value).join(', ');
            result.warnings.push({
              source: 'metadata',
              message: `⚠️ CORPORATE CLASSIFIED DOCUMENT — This PDF contains classification tags in its metadata: ${tags}. Uploading this to an AI chatbot may violate your organization's data policy.`,
              findings: classificationFindings
            });
          }

          // General metadata warning
          const metaFields = metaResult.findings.filter(f => f.type === 'PDF_METADATA');
          if (metaFields.length > 0) {
            result.warnings.push({
              source: 'metadata',
              message: `PDF contains hidden metadata (Author, Title, Subject) that may reveal your identity or organization. Tap "Redact & Send" to strip it.`,
              findings: []
            });
          }
        }
        // Store metadata fields for use during redaction
        result._pdfMetaFields = metaResult.fields;
      }
      // ── DOCX ──
      else if (ext === 'docx' || mimeType === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document') {
        const extracted = await extractDOCXText(file);
        if (extracted.error) {
          result.warnings.push({ source: 'extraction', message: extracted.error, findings: [] });
        }
        if (extracted.text) {
          result.findings = window.PIIDetector ? window.PIIDetector.scan(extracted.text) : [];
        }
      }


      // ── Text-based files ──
      else if (
        mimeType.startsWith('text/') ||
        ['txt', 'csv', 'json', 'xml', 'yaml', 'yml', 'md', 'log', 'sql', 'env', 'ini', 'conf', 'cfg', 'properties'].includes(ext) ||
        mimeType === 'application/json' ||
        mimeType === 'application/xml'
      ) {
        const text = await readAsText(file);
        result.findings = window.PIIDetector ? window.PIIDetector.scan(text) : [];
      }
      // ── Unknown files ──
      else {
        // Try reading as text anyway
        try {
          const text = await readAsText(file);
          if (text && text.length > 0 && !/[\x00-\x08\x0E-\x1F]/.test(text.slice(0, 1000))) {
            result.findings = window.PIIDetector ? window.PIIDetector.scan(text) : [];
          } else {
            result.warnings.push({
              source: 'unknown',
              message: `Binary file "${file.name}" cannot be scanned for text-based PII. Review before uploading.`,
              findings: []
            });
          }
        } catch (e) {
          result.warnings.push({
            source: 'unknown',
            message: `Could not read "${file.name}" for PII scanning.`,
            findings: []
          });
        }
      }
    } catch (e) {
      result.error = `Error scanning file: ${e.message}`;
    }

    return result;
  }

  /**
   * Scan multiple files.
   * @param {FileList|File[]} files
   * @returns {Promise<Array>}
   */
  async function scanFiles(files) {
    const results = [];
    for (const file of files) {
      results.push(await scanFile(file));
    }
    return results;
  }

  /**
   * Redact a file based on scan findings and selected indices.
   * @param {File} file 
   * @param {Object} result - The result object from scanFile
   * @param {Set<number>} selectedIndices - Indices of findings to redact
   * @returns {Promise<File|null>} A new File object, or null if no redaction possible
   */
  async function redactFile(file, result, selectedIndices) {
    if (!window.PIIDetector || !selectedIndices || selectedIndices.size === 0) return file;

    const ext = file.name.split('.').pop()?.toLowerCase();
    const mimeType = file.type.toLowerCase();

    try {
      // ── PDF ──
      // Instead of changing the file extension to .txt (which breaks ChatGPT's presigned uploads),
      // we use pdf-lib to generate a new valid PDF containing the redacted text.
      if (ext === 'pdf' || mimeType === 'application/pdf') {
        const extracted = await extractPDFText(file);
        if (!extracted.text) return file;

        // Filter out metadata-only findings for text redaction
        const textFindings = result.findings.filter(f => f.type !== 'PDF_METADATA' && f.type !== 'PDF_CLASSIFICATION');
        const redactedText = window.PIIDetector.redact(extracted.text, textFindings, selectedIndices);

        if (window.PDFLib) {
          const pdfDoc = await window.PDFLib.PDFDocument.create();
          const font = await pdfDoc.embedFont(window.PDFLib.StandardFonts.Helvetica);

          // ── STRIP ALL METADATA ──
          await stripPDFMetadata(pdfDoc);

          // Basic pagination to prevent overflowing the page bottom
          const lines = redactedText.split('\n');
          let page = pdfDoc.addPage();
          let { width, height } = page.getSize();
          let y = height - 50;

          page.drawText('--- REDACTED SECURE COPY (Metadata Stripped) ---', { x: 50, y, size: 14, font });
          y -= 30;

          for (const line of lines) {
            const words = line.split(' ');
            let currentLine = '';
            const chunks = [];
            
            for (const word of words) {
              if ((currentLine + word).length > 75) {
                if (currentLine) {
                  chunks.push(currentLine.trim());
                  currentLine = word + ' ';
                } else {
                  // Word itself is > 75 chars
                  const splitWord = word.match(/.{1,75}/g) || [''];
                  for (let i = 0; i < splitWord.length - 1; i++) {
                    chunks.push(splitWord[i]);
                  }
                  currentLine = splitWord[splitWord.length - 1] + ' ';
                }
              } else {
                currentLine += word + ' ';
              }
            }
            if (currentLine.trim()) {
              chunks.push(currentLine.trim());
            } else if (chunks.length === 0) {
              chunks.push('');
            }

            for (const chunk of chunks) {
              if (y < 50) {
                page = pdfDoc.addPage();
                y = height - 50;
              }
              page.drawText(chunk, { x: 50, y, size: 11, font });
              y -= 14;
            }
          }

          const pdfBytes = await pdfDoc.save();
          const newName = file.name.replace(/\.[^/.]+$/, "") + "_redacted.pdf";
          return new File([pdfBytes], newName, { type: 'application/pdf' });
        } else {
          // Fallback if pdf-lib didn't load
          const newName = file.name.replace(/\.[^/.]+$/, "") + "_redacted.txt";
          return new File([redactedText], newName, { type: 'text/plain' });
        }
      }

      // ── DOCX ──
      else if (ext === 'docx' || mimeType === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document') {
        const extracted = await extractDOCXText(file);
        if (!extracted.text) return file;
        const redactedText = window.PIIDetector.redact(extracted.text, result.findings, selectedIndices);

        // Outputting a clean .txt file instead of trying to rebuild a fragile .docx archive
        // Since we hijack the upload at the DOM Event level, React gracefully accepts the .txt
        const newName = file.name.replace(/\.[^/.]+$/, "") + "_redacted.txt";
        return new File([redactedText], newName, { type: 'text/plain' });
      }




      // ── Text-based files ──
      else {
        try {
          const text = await readAsText(file);
          const redactedText = window.PIIDetector.redact(text, result.findings, selectedIndices);
          const newName = file.name.includes('.') ? file.name.replace(/\.[^/.]+$/, (match) => "_redacted" + match) : file.name + "_redacted";
          return new File([redactedText], newName, { type: file.type || 'text/plain' });
        } catch (e) {
          return file;
        }
      }
    } catch (e) {
      console.error('[SecurePrompt] Redaction failed:', e);
      return file;
    }
  }

  return { scanFile, scanFiles, redactFile };
})();

if (typeof window !== 'undefined') {
  window.FileScanner = FileScanner;
}
