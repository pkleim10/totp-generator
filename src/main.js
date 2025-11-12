// TOTP Generator using RFC 6238 standard
// Time step: 30 seconds
// Code length: 6 digits
// Algorithm: HMAC-SHA1

/**
 * Base32 alphabet as per RFC 4648
 */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decodes a Base32 string to bytes
 * @param {string} base32 - Base32 encoded string
 * @returns {Uint8Array} Decoded bytes
 */
function base32Decode(base32) {
  // Remove whitespace, dashes, and padding
  const cleaned = base32.toUpperCase().replace(/\s+/g, '').replace(/-/g, '').replace(/=+$/, '');
  
  if (cleaned.length === 0) {
    return new Uint8Array(0);
  }
  
  const outputLength = Math.floor((cleaned.length * 5) / 8);
  const output = new Uint8Array(outputLength);
  
  let bits = 0;
  let value = 0;
  let index = 0;
  
  for (let i = 0; i < cleaned.length; i++) {
    const charIndex = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (charIndex === -1) {
      throw new Error(`Invalid Base32 character: ${cleaned[i]}`);
    }
    
    value = (value << 5) | charIndex;
    bits += 5;
    
    if (bits >= 8) {
      output[index++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  
  return output.slice(0, index);
}

/**
 * Generates HMAC-SHA1 hash
 * @param {Uint8Array} key - Secret key
 * @param {Uint8Array} message - Message to hash
 * @returns {Promise<Uint8Array>} HMAC-SHA1 hash
 */
async function hmacSha1(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature);
}

/**
 * Generates a TOTP code according to RFC 6238
 * @param {string} secret - Base32 encoded shared secret
 * @param {number} timestamp - Unix timestamp in milliseconds
 * @param {number} digits - Number of digits (default: 6)
 * @param {number} period - Time step in seconds (default: 30)
 * @returns {Promise<string>} TOTP code
 */
async function generateTOTP(secret, timestamp, digits = 6, period = 30) {
  // Decode the secret from Base32
  const key = base32Decode(secret);
  
  if (key.length === 0) {
    throw new Error('Invalid secret: decoded key is empty');
  }
  
  // Calculate time counter: T = floor((currentUnixTime - T0) / X)
  // T0 = 0 (Unix epoch), X = period (30 seconds)
  const unixTimeSeconds = Math.floor(timestamp / 1000);
  const timeCounter = Math.floor(unixTimeSeconds / period);
  
  // Encode counter as 8-byte big-endian integer (RFC 6238)
  const msg = new Uint8Array(8);
  let time = timeCounter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = time & 0xff;
    time = time >>> 8;
  }
  
  // Compute HMAC-SHA1
  const hmac = await hmacSha1(key, msg);
  
  // Dynamic truncation as per RFC 4226
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24) |
                 ((hmac[offset + 1] & 0xff) << 16) |
                 ((hmac[offset + 2] & 0xff) << 8) |
                 (hmac[offset + 3] & 0xff);
  
  // Generate code
  const code = binary % Math.pow(10, digits);
  return code.toString().padStart(digits, '0');
}

/**
 * Generates a random Base32 secret key
 * @param {number} length - Length in bytes (default: 20, which is 160 bits)
 * @returns {string} Base32 encoded secret
 */
function generateSecret(length = 20) {
  const randomBytes = new Uint8Array(length);
  crypto.getRandomValues(randomBytes);
  
  let result = '';
  let bits = 0;
  let value = 0;
  
  for (let i = 0; i < randomBytes.length; i++) {
    value = (value << 8) | randomBytes[i];
    bits += 8;
    
    while (bits >= 5) {
      result += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f];
      value = value & ((1 << (bits - 5)) - 1);
      bits -= 5;
    }
  }
  
  if (bits > 0) {
    result += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  
  // Add padding if needed (Base32 padding uses '=' characters)
  while (result.length % 8 !== 0) {
    result += '=';
  }
  
  return result;
}

/**
 * Updates the TOTP display
 */
async function updateTOTP() {
  const secretInput = document.getElementById('secret-input');
  const totpValue = document.getElementById('totp-value');
  const totpTime = document.getElementById('totp-time');
  
  const secret = secretInput.value.trim();
  
  if (!secret) {
    totpValue.textContent = '------';
    totpTime.textContent = 'Enter a secret to generate TOTP code';
    return;
  }
  
  try {
    const code = await generateTOTP(secret, Date.now(), 6, 30);
    totpValue.textContent = code;
    
    // Calculate time remaining
    const period = 30;
    const currentTime = Math.floor(Date.now() / 1000);
    const timeInStep = currentTime % period;
    const secondsRemaining = period - timeInStep;
    
    totpTime.textContent = `Valid for ${secondsRemaining} more second${secondsRemaining !== 1 ? 's' : ''}`;
  } catch (error) {
    totpValue.textContent = 'ERROR';
    totpTime.textContent = error.message || 'Invalid secret';
  }
}

// Initialize
document.addEventListener('DOMContentLoaded', () => {
  const secretInput = document.getElementById('secret-input');
  const generateSecretBtn = document.getElementById('generate-secret-btn');
  const secretDisplay = document.getElementById('secret-display');
  
  // Generate a default secret on load
  const defaultSecret = generateSecret();
  secretDisplay.textContent = defaultSecret;
  secretInput.value = defaultSecret;
  
  // Generate new secret button
  if (generateSecretBtn) {
    generateSecretBtn.addEventListener('click', () => {
      const newSecret = generateSecret();
      secretDisplay.textContent = newSecret;
      secretInput.value = newSecret;
      updateTOTP();
    });
  }
  
  // Update on input change
  secretInput.addEventListener('input', updateTOTP);
  
  // Initial update
  updateTOTP();
  
  // Update every second to refresh the countdown
  setInterval(updateTOTP, 1000);
});
