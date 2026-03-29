const ui = {
  generateKeysBtn: document.getElementById("generateKeysBtn"),
  clearBtn: document.getElementById("clearBtn"),
  downloadPackageBtn: document.getElementById("downloadPackageBtn"),
  lockImageBtn: document.getElementById("lockImageBtn"),
  unlockImageBtn: document.getElementById("unlockImageBtn"),
  publicKeyInput: document.getElementById("publicKeyInput"),
  privateKeyInput: document.getElementById("privateKeyInput"),
  imageFileInput: document.getElementById("imageFileInput"),
  packageFileInput: document.getElementById("packageFileInput"),
  statusBox: document.getElementById("statusBox"),
  originalCanvas: document.getElementById("originalCanvas"),
  distortedCanvas: document.getElementById("distortedCanvas"),
  restoredCanvas: document.getElementById("restoredCanvas")
};

const state = {
  originalImageData: null,
  distortedImageData: null,
  currentPackage: null
};

ui.generateKeysBtn.addEventListener("click", generateKeys);
ui.clearBtn.addEventListener("click", clearAll);
ui.lockImageBtn.addEventListener("click", lockImage);
ui.unlockImageBtn.addEventListener("click", unlockImage);
ui.downloadPackageBtn.addEventListener("click", downloadPackage);
ui.imageFileInput.addEventListener("change", onImageSelected);

function setStatus(message, isError = false) {
  ui.statusBox.style.color = isError ? "#ff8f87" : "#59d3a8";
  ui.statusBox.textContent = message;
}

function clearCanvas(canvas) {
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  canvas.width = 0;
  canvas.height = 0;
}

function drawImageDataToCanvas(imageData, canvas) {
  canvas.width = imageData.width;
  canvas.height = imageData.height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.putImageData(imageData, 0, 0);
}

function readFileAsDataURL(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("Failed to read file as data URL."));
    reader.readAsDataURL(file);
  });
}

function readFileAsText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("Failed to read file as text."));
    reader.readAsText(file);
  });
}

function normalizePem(pem) {
  return pem.replace(/\r/g, "").trim();
}

function pemToArrayBuffer(pem) {
  const normalized = normalizePem(pem);
  const body = normalized
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function arrayBufferToPem(buffer, type) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = btoa(binary);
  const chunks = base64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${type}-----\n${chunks.join("\n")}\n-----END ${type}-----`;
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function stringToBytes(value) {
  return new TextEncoder().encode(value);
}

async function importPublicKey(publicPem) {
  return crypto.subtle.importKey(
    "spki",
    pemToArrayBuffer(publicPem),
    {
      name: "RSA-OAEP",
      hash: "SHA-256"
    },
    true,
    ["encrypt"]
  );
}

async function importPrivateKey(privatePem) {
  return crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privatePem),
    {
      name: "RSA-OAEP",
      hash: "SHA-256"
    },
    true,
    ["decrypt"]
  );
}

function makeXorshift(seedWords) {
  let x = seedWords[0] | 0;
  let y = seedWords[1] | 0;
  let z = seedWords[2] | 0;
  let w = seedWords[3] | 0;

  if ((x | y | z | w) === 0) {
    x = 123456789;
    y = 362436069;
    z = 521288629;
    w = 88675123;
  }

  return () => {
    const t = x ^ (x << 11);
    x = y;
    y = z;
    z = w;
    w = (w ^ (w >>> 19) ^ (t ^ (t >>> 8))) | 0;
    return (w >>> 0) / 4294967296;
  };
}

async function deriveDigestBytes(seedBytes, publicKeyText, label) {
  const pubBytes = stringToBytes(normalizePem(publicKeyText));
  const labelBytes = stringToBytes(label);
  const mix = new Uint8Array(seedBytes.length + pubBytes.length + labelBytes.length + 1);
  mix.set(seedBytes, 0);
  mix.set(pubBytes, seedBytes.length);
  mix.set(labelBytes, seedBytes.length + pubBytes.length);
  mix[mix.length - 1] = 0x5a;
  const digest = await crypto.subtle.digest("SHA-256", mix);
  return new Uint8Array(digest);
}

function digestToSeedWords(digestBytes) {
  const words = new Int32Array(4);
  for (let i = 0; i < 4; i += 1) {
    const offset = i * 4;
    words[i] =
      (digestBytes[offset] << 24) |
      (digestBytes[offset + 1] << 16) |
      (digestBytes[offset + 2] << 8) |
      digestBytes[offset + 3];
  }
  return words;
}

function buildCharCodes(publicKeyText) {
  const normalized = normalizePem(publicKeyText).replace(/\s+/g, "");
  const chars = normalized.length > 0 ? normalized : "yakshi";
  const codes = new Uint16Array(chars.length);
  for (let i = 0; i < chars.length; i += 1) {
    codes[i] = chars.charCodeAt(i);
  }
  return codes;
}

function buildPermutation(pixelCount, randomFn) {
  const perm = new Uint32Array(pixelCount);
  for (let i = 0; i < pixelCount; i += 1) {
    perm[i] = i;
  }
  for (let i = pixelCount - 1; i > 0; i -= 1) {
    const j = Math.floor(randomFn() * (i + 1));
    const tmp = perm[i];
    perm[i] = perm[j];
    perm[j] = tmp;
  }
  return perm;
}

async function distortImageData(imageData, seedBytes, publicKeyText) {
  const pixelCount = imageData.width * imageData.height;
  const src = imageData.data;
  const output = new Uint8ClampedArray(src.length);

  const permutationDigest = await deriveDigestBytes(seedBytes, publicKeyText, "permutation");
  const channelDigest = await deriveDigestBytes(seedBytes, publicKeyText, "channels");
  const permRng = makeXorshift(digestToSeedWords(permutationDigest));
  const channelRng = makeXorshift(digestToSeedWords(channelDigest));
  const permutation = buildPermutation(pixelCount, permRng);
  const charCodes = buildCharCodes(publicKeyText);

  for (let i = 0; i < pixelCount; i += 1) {
    const srcOffset = i * 4;
    const dstPixelIndex = permutation[i];
    const dstOffset = dstPixelIndex * 4;

    const keyCode = charCodes[i % charCodes.length] & 0xff;
    const noise = Math.floor(channelRng() * 256) & 0xff;
    const k1 = (keyCode + noise) & 0xff;
    const k2 = ((keyCode * 7) + (noise * 3)) & 0xff;

    output[dstOffset] = (src[srcOffset] + k1) & 0xff;
    output[dstOffset + 1] = src[srcOffset + 1] ^ k1;
    output[dstOffset + 2] = (src[srcOffset + 2] + k2) & 0xff;
    output[dstOffset + 3] = src[srcOffset + 3];
  }

  return new ImageData(output, imageData.width, imageData.height);
}

async function restoreImageData(distortedImageData, seedBytes, publicKeyText) {
  const pixelCount = distortedImageData.width * distortedImageData.height;
  const src = distortedImageData.data;
  const output = new Uint8ClampedArray(src.length);

  const permutationDigest = await deriveDigestBytes(seedBytes, publicKeyText, "permutation");
  const channelDigest = await deriveDigestBytes(seedBytes, publicKeyText, "channels");
  const permRng = makeXorshift(digestToSeedWords(permutationDigest));
  const channelRng = makeXorshift(digestToSeedWords(channelDigest));
  const permutation = buildPermutation(pixelCount, permRng);
  const charCodes = buildCharCodes(publicKeyText);

  for (let i = 0; i < pixelCount; i += 1) {
    const originalOffset = i * 4;
    const srcPixelIndex = permutation[i];
    const srcOffset = srcPixelIndex * 4;

    const keyCode = charCodes[i % charCodes.length] & 0xff;
    const noise = Math.floor(channelRng() * 256) & 0xff;
    const k1 = (keyCode + noise) & 0xff;
    const k2 = ((keyCode * 7) + (noise * 3)) & 0xff;

    output[originalOffset] = (src[srcOffset] - k1 + 256) & 0xff;
    output[originalOffset + 1] = src[srcOffset + 1] ^ k1;
    output[originalOffset + 2] = (src[srcOffset + 2] - k2 + 256) & 0xff;
    output[originalOffset + 3] = src[srcOffset + 3];
  }

  return new ImageData(output, distortedImageData.width, distortedImageData.height);
}

async function imageFileToImageData(file) {
  const dataUrl = await readFileAsDataURL(file);
  return imageDataFromDataUrl(dataUrl);
}

async function imageDataFromDataUrl(dataUrl) {
  const img = new Image();
  img.src = dataUrl;

  await new Promise((resolve, reject) => {
    img.onload = resolve;
    img.onerror = () => reject(new Error("Could not decode the selected image."));
  });

  const canvas = document.createElement("canvas");
  canvas.width = img.naturalWidth;
  canvas.height = img.naturalHeight;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(img, 0, 0);
  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}

async function onImageSelected() {
  try {
    const file = ui.imageFileInput.files && ui.imageFileInput.files[0];
    if (!file) {
      return;
    }
    setStatus("Reading selected image...");
    state.originalImageData = await imageFileToImageData(file);
    drawImageDataToCanvas(state.originalImageData, ui.originalCanvas);
    clearCanvas(ui.distortedCanvas);
    clearCanvas(ui.restoredCanvas);
    state.distortedImageData = null;
    state.currentPackage = null;
    ui.downloadPackageBtn.disabled = true;
    setStatus(`Loaded ${file.name}. Ready to distort.`);
  } catch (error) {
    setStatus(error.message, true);
  }
}

async function generateKeys() {
  try {
    setStatus("Generating RSA key pair (2048-bit)...");
    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true,
      ["encrypt", "decrypt"]
    );

    const spki = await crypto.subtle.exportKey("spki", keyPair.publicKey);
    const pkcs8 = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
    ui.publicKeyInput.value = arrayBufferToPem(spki, "PUBLIC KEY");
    ui.privateKeyInput.value = arrayBufferToPem(pkcs8, "PRIVATE KEY");
    setStatus("Key pair generated. You can now distort images with the public key.");
  } catch (error) {
    setStatus(`Failed to generate keys: ${error.message}`, true);
  }
}

async function lockImage() {
  try {
    if (!state.originalImageData) {
      throw new Error("Choose an image first.");
    }

    const publicPem = normalizePem(ui.publicKeyInput.value);
    if (!publicPem.includes("BEGIN PUBLIC KEY")) {
      throw new Error("Provide a valid PEM public key.");
    }

    setStatus("Importing public key...");
    const publicKey = await importPublicKey(publicPem);

    const seed = crypto.getRandomValues(new Uint8Array(32));

    setStatus("Running key-driven distortion...");
    const distorted = await distortImageData(state.originalImageData, seed, publicPem);
    state.distortedImageData = distorted;
    drawImageDataToCanvas(distorted, ui.distortedCanvas);

    setStatus("Encrypting distortion seed with public key...");
    const encryptedSeedBuffer = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      publicKey,
      seed
    );

    const tempCanvas = document.createElement("canvas");
    drawImageDataToCanvas(distorted, tempCanvas);
    const distortedDataUrl = tempCanvas.toDataURL("image/png");

    state.currentPackage = {
      format: "yakshi-image-lock-v1",
      createdAt: new Date().toISOString(),
      width: distorted.width,
      height: distorted.height,
      publicKey: publicPem,
      encryptedSeed: bytesToBase64(new Uint8Array(encryptedSeedBuffer)),
      distortedPngDataUrl: distortedDataUrl
    };

    ui.downloadPackageBtn.disabled = false;
    setStatus(
      "Distortion complete. Download the .yakshi package. Only the matching private key can restore it."
    );
  } catch (error) {
    setStatus(`Failed to distort image: ${error.message}`, true);
  }
}

async function unlockImage() {
  try {
    const privatePem = normalizePem(ui.privateKeyInput.value);
    if (!privatePem.includes("BEGIN PRIVATE KEY")) {
      throw new Error("Provide a valid PEM private key.");
    }

    const packageFile = ui.packageFileInput.files && ui.packageFileInput.files[0];
    if (!packageFile) {
      throw new Error("Select a .yakshi package file to restore.");
    }

    setStatus("Reading package file...");
    const packageText = await readFileAsText(packageFile);
    const pkg = JSON.parse(packageText);

    if (pkg.format !== "yakshi-image-lock-v1") {
      throw new Error("Unsupported package format.");
    }

    if (!pkg.publicKey || !pkg.encryptedSeed || !pkg.distortedPngDataUrl) {
      throw new Error("Package is missing required fields.");
    }

    setStatus("Importing private key...");
    const privateKey = await importPrivateKey(privatePem);

    setStatus("Decrypting locked seed...");
    let seedBuffer;
    try {
      seedBuffer = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        privateKey,
        base64ToBytes(pkg.encryptedSeed)
      );
    } catch (decryptError) {
      throw new Error("Private key does not match this package.");
    }

    setStatus("Loading distorted image from package...");
    const distortedImageData = await imageDataFromDataUrl(pkg.distortedPngDataUrl);

    drawImageDataToCanvas(distortedImageData, ui.distortedCanvas);

    setStatus("Restoring original image with private key...");
    const restored = await restoreImageData(
      distortedImageData,
      new Uint8Array(seedBuffer),
      pkg.publicKey
    );

    drawImageDataToCanvas(restored, ui.restoredCanvas);
    setStatus("Image restored successfully.");
  } catch (error) {
    setStatus(`Failed to restore image: ${error.message}`, true);
  }
}

function downloadPackage() {
  if (!state.currentPackage) {
    setStatus("No package available yet.", true);
    return;
  }

  const blob = new Blob([JSON.stringify(state.currentPackage, null, 2)], {
    type: "application/json"
  });

  const now = new Date();
  const stamp = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(
    now.getDate()
  ).padStart(2, "0")}_${String(now.getHours()).padStart(2, "0")}${String(
    now.getMinutes()
  ).padStart(2, "0")}${String(now.getSeconds()).padStart(2, "0")}`;

  const anchor = document.createElement("a");
  anchor.href = URL.createObjectURL(blob);
  anchor.download = `yakshi_${stamp}.yakshi`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(anchor.href);

  setStatus("Downloaded .yakshi package.");
}

function clearAll() {
  ui.imageFileInput.value = "";
  ui.packageFileInput.value = "";
  state.originalImageData = null;
  state.distortedImageData = null;
  state.currentPackage = null;
  ui.downloadPackageBtn.disabled = true;
  clearCanvas(ui.originalCanvas);
  clearCanvas(ui.distortedCanvas);
  clearCanvas(ui.restoredCanvas);
  setStatus("Cleared loaded files, canvases, and package state.");
}
