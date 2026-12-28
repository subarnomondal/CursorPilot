const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const WHISPER_ZIP_URL = 'https://github.com/ggml-org/whisper.cpp/releases/download/b5907/whisper-bin-x64.zip';
const MODEL_URL = 'https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base-q5_1.bin';

const vendorDir = path.join(__dirname, '..', 'vendor', 'whisper');
const modelPath = path.join(vendorDir, 'ggml-base-q5_1.bin');
const cliPath = path.join(vendorDir, 'whisper-cli.exe');

function hasBinary() {
  return fs.existsSync(cliPath) || fs.existsSync(path.join(vendorDir, 'Release', 'whisper-cli.exe'));
}

fs.mkdirSync(vendorDir, { recursive: true });

if (!hasBinary()) {
  const zipPath = path.join(vendorDir, 'whisper-bin-x64.zip');
  console.log('Downloading whisper.cpp Windows x64 binary...');
  execFileSync('curl.exe', ['-fL', '-o', zipPath, WHISPER_ZIP_URL], { stdio: 'inherit' });
  console.log('Extracting whisper.cpp...');
  execFileSync('tar.exe', ['-xf', zipPath, '-C', vendorDir], { stdio: 'inherit' });
  fs.unlinkSync(zipPath);
  // Flatten Release/ if archive nested binaries inside it
  const relDir = path.join(vendorDir, 'Release');
  if (fs.existsSync(relDir)) {
    for (const f of fs.readdirSync(relDir)) {
      fs.renameSync(path.join(relDir, f), path.join(vendorDir, f));
    }
    fs.rmdirSync(relDir);
  }
}

if (!fs.existsSync(modelPath)) {
  console.log('Downloading ggml-base-q5_1.bin (~57 MB)...');
  execFileSync('curl.exe', ['-fL', '-o', modelPath, MODEL_URL], { stdio: 'inherit' });
}

console.log('Whisper offline STT assets ready in vendor/whisper.');
