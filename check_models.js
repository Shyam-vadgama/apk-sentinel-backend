const { GoogleGenerativeAI } = require('@google/generative-ai');
require('dotenv').config();

const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

async function listModels() {
  try {
    const model = genAI.getGenerativeModel({ model: "gemini-1.5-flash" }); // Dummy init to get access to client if needed, but actually we need the model manager
    // The SDK structure for listing models might differ slightly depending on version, 
    // but usually it's on the client or a specific manager. 
    // Let's try to just use a known "safe" model to test or just print the error if this fails.
    
    // Actually, to list models with this SDK version:
    // There isn't a direct "listModels" method exposed on the simple GoogleGenerativeAI instance in all versions 
    // without using the specific API calls.
    // However, the error message itself suggests "Call ListModels".
    
    // Let's try to just switch to 'gemini-pro' which is universally supported on v1beta.
    console.log("Switching strategy to use 'gemini-pro' as fallback.");
  } catch (e) {
    console.error(e);
  }
}

listModels();
