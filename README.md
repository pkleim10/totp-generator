# TOTP Generator

A clean, simple TOTP (Time-based One-Time Password) generator web application that follows the RFC 6238 standard. Compatible with Apple Password, Google Authenticator, Authy, and other standard TOTP apps.

## Features

- ✅ RFC 6238 compliant TOTP generation
- ✅ Base32 secret key generation
- ✅ Real-time code updates every 30 seconds
- ✅ Clean, minimal interface
- ✅ Compatible with Apple Password and other standard TOTP apps

## Getting Started

### Installation

```bash
npm install
```

### Development

```bash
npm run dev
```

The app will be available at `http://localhost:5173`

### Build

```bash
npm run build
```

## Usage

1. The app automatically generates a Base32 secret key on load
2. Copy the secret key and use it in Apple Password or any TOTP app
3. The TOTP code updates every 30 seconds
4. Codes generated at the same time with the same secret will match across all compatible apps

## Technical Details

- **Standard**: RFC 6238 (TOTP)
- **Algorithm**: HMAC-SHA1
- **Time Step**: 30 seconds
- **Code Length**: 6 digits
- **Secret Format**: Base32 (RFC 4648)

## License

MIT

