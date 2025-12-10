const express = require('express');
const multer = require('multer');
const cors = require('cors');
const ApkReader = require('adbkit-apkreader');
const { GoogleGenerativeAI } = require('@google/generative-ai');
const fs = require('fs');
const AdmZip = require('adm-zip');
require('dotenv').config();

const app = express();
const upload = multer({ dest: 'uploads/' });

app.use(cors());
app.use(express.json());

// Initialize Gemini
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY || 'YOUR_API_KEY_HERE');

function extractInterestingStrings(buffer) {
    // Simple implementation of 'strings' command logic
    // We look for sequences of printable characters
    let currentString = '';
    const strings = [];
    const minLength = 4;
    
    // Scan only first 2MB to save time/memory if file is huge
    const limit = Math.min(buffer.length, 2 * 1024 * 1024);

    for (let i = 0; i < limit; i++) {
        const byte = buffer[i];
        if (byte >= 32 && byte <= 126) {
            currentString += String.fromCharCode(byte);
        } else {
            if (currentString.length >= minLength) {
                // Filter for "interesting" content to reduce token usage
                if (
                    currentString.includes('http') || 
                    currentString.includes('://') ||
                    currentString.match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/) || // IP
                    ['password', 'admin', 'root', 'exec', 'shell', 'sms', 'camera', 'gps', 'hack', 'bypass'].some(k => currentString.toLowerCase().includes(k))
                ) {
                   strings.push(currentString);
                }
            }
            currentString = '';
        }
    }
    // Limit to top 200 strings
    return strings.slice(0, 200);
}

app.post('/analyze', upload.single('apk'), async (req, res) => {
  if (!req.file) {
    return res.status(400).send('No file uploaded.');
  }

  const sourceUrl = req.body.sourceUrl || 'Unknown';

  try {
    const reader = await ApkReader.open(req.file.path);
    const manifest = await reader.readManifest();
    
    // Extract basic info
    const permissions = manifest.usesPermissions || [];
    const permissionNames = permissions.map(p => p.name);
    const version = manifest.versionName || manifest.versionCode || 'Unknown';
    const pkg = manifest.package;

    // Decompile/Extract Code Strings
    let codeAnalysis = "Could not analyze code (classes.dex not found)";
    try {
        const zip = new AdmZip(req.file.path);
        const zipEntries = zip.getEntries();
        const classesDex = zipEntries.find(entry => entry.entryName === 'classes.dex');
        
        if (classesDex) {
            const dexData = classesDex.getData();
            const strings = extractInterestingStrings(dexData);
            codeAnalysis = `Found ${strings.length} suspicious strings in classes.dex:\n` + JSON.stringify(strings);
        }
    } catch (e) {
        console.error("Zip error:", e);
        codeAnalysis = "Error reading APK structure.";
    }

    // AI Analysis
    const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash-lite" });
    const prompt = `
      Analyze this Android APK for security risks, phishing, and malware.
      
      METADATA:
      - Package: ${pkg}
      - Version: ${version}
      - Declared Source URL (User provided): ${sourceUrl}
      - Permissions: ${JSON.stringify(permissionNames)}
      
      CODE ANALYSIS (Strings extracted from classes.dex):
      ${codeAnalysis}
      
      YOUR TASK:
      1. Check the "Source URL" (if provided). Is it a known official store or a potentially sketchy site? 
      2. Analyze permissions: Are they excessive?
      3. Analyze Code Strings: Do you see hardcoded IPs, suspicious URLs, or commands?
      4. Compare declared permissions with code evidence (e.g. finding "sendTextMessage" in code but permission is missing? or vice versa).
      
      Provide JSON response ONLY:
      {
        "isHarmful": boolean,
        "riskLevel": "Low" | "Medium" | "High" | "Critical",
        "trustScore": number,
        "vulnerabilityCount": number,
        "vulnerabilities": ["list", "of", "issues"],
        "sourceAssessment": "Opinion on the source URL",
        "analysis": "Detailed summary for the user"
      }
    `;

    const result = await model.generateContent(prompt);
    const response = await result.response;
    const text = response.text();
    
    // Clean up file
    fs.unlinkSync(req.file.path);

    // Parse JSON
    let jsonResponse;
    try {
        const cleanText = text.replace(/```json/g, '').replace(/```/g, '').trim();
        jsonResponse = JSON.parse(cleanText);
    } catch (e) {
        jsonResponse = { 
            isHarmful: true, 
            riskLevel: "Unknown", 
            analysis: "Failed to parse AI response. Raw: " + text, 
            vulnerabilities: [] 
        };
    }

    res.json(jsonResponse);

  } catch (error) {
    console.error(error);
    if (req.file) fs.unlinkSync(req.file.path);
    res.status(500).send('Error processing APK: ' + error.message);
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`Local Access: http://localhost:${PORT}`);
  
  const { networkInterfaces } = require('os');
  const nets = networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`Network Access: http://${net.address}:${PORT}`);
      }
    }
  }
});
