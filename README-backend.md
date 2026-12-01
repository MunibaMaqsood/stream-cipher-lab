# Stream Cipher Lab: Node.js backend guide

Students: Muniba Maqsood, Alishba Rasool
Course: Introduction to Cryptography
Instructor: Prof. Dr. Syed Ahtisham Ul Haq Bokhri

## What is Node.js?

Node.js lets you run JavaScript outside the browser, on your computer or a server.
Our backend is one file, `server.js`. It uses only Node's built-in modules (`http`, `fs`, `path`), so there is **nothing to install with npm**.

The browser page (`index.html`) is the frontend. The server (`server.js`) is the backend: it serves the page and runs the cipher code behind an API.

## 1. Install Node.js (once)

1. Download the **LTS** version from https://nodejs.org and install it with the default options.
2. Open **Command Prompt** or the **VS Code terminal** and check:
   ```
   node -v
   npm -v
   ```
   Both should print a version number (Node 18 or newer).

## 2. Set up the project folder

Put these files in one folder (for example `stream-cipher-lab`):

```
stream-cipher-lab/
  index.html        (the frontend)
  server.js         (the backend)
  package.json
  README-backend.md
```

## 3. Run the server

In the terminal, go to the folder and start it:

```
cd path\to\stream-cipher-lab
node server.js
```

(or `npm start`). You should see:

```
Stream Cipher Lab running at http://localhost:3000
```

Open http://localhost:3000 in your browser. Press **Ctrl + C** in the terminal to stop the server.
If port 3000 is busy, run `set PORT=3001` and then `node server.js` (Command Prompt), or use `$env:PORT=3001; node server.js` (PowerShell).

## 4. API routes

All routes take and return JSON. Errors return status 400 with `{"error": "..."}`.

| Method and route | Lab tab | Body fields |
|---|---|---|
| `GET /api/health` | check | none |
| `POST /api/encrypt` | 1. XOR basics | `message`, `seed`, optional `decryptSeed` |
| `POST /api/keystream-reuse` | 2. Keystream reuse | `message1`, `message2`, `seed`, `mode` (`same`, `diff`, `nonce`), `crib` |
| `POST /api/bitflip` | 3. Bit flipping | `original`, `wanted`, `seed` |
| `POST /api/attack/seed` | 4. Seed recovery | `seed`, `message`, `known` |
| `POST /api/lfsr` | 5. LFSR lab | `seed` (8 bits as text), `taps` (list of 1 to 8), `message` |

## 5. Test the API

**PowerShell (Windows):**
```
Invoke-RestMethod -Uri http://localhost:3000/api/encrypt -Method Post -ContentType "application/json" -Body '{"message":"HELLO","seed":42}'
```

**curl (Git Bash, Mac, Linux):**
```
curl -X POST http://localhost:3000/api/encrypt -H "Content-Type: application/json" -d '{"message":"HELLO","seed":42}'
```

Expected: JSON with `messageHex`, `keystreamHex`, `cipherHex` and `decrypted: "HELLO"`.

More examples:
```
{"message1":"ATTACK AT DAWN","message2":"RETREAT AT DUSK","seed":2024,"mode":"same","crib":" AT "}   -> /api/keystream-reuse
{"original":"PAY BOB 100 RS","wanted":"PAY BOB 900 RS","seed":7}                                    -> /api/bitflip
{"seed":"10110101","taps":[8,6,5,4],"message":"HI"}                                                 -> /api/lfsr
```

## 6. Understanding server.js (for your viva)

1. **Cipher helpers** (`ks`, `xor`, `en`): the toy keystream generator and XOR.
2. **LFSR helpers** (`lfsrBits`, `lfsrPeriod`, `bm`): the register, its period, and the Berlekamp-Massey attack.
3. **`routes` object:** one function per API route. Each reads the JSON body, checks the input, runs the cipher, and returns a result.
4. **`http.createServer`:** receives each request, finds the matching route, and sends back JSON. It also serves `index.html` at `/`.
5. **Validation:** limits on text length and body size, and clear 400 errors for bad input.
6. **CORS header:** lets a page hosted on GitHub Pages call the server if you deploy it online.

## 7. Put the backend online (optional)

GitHub Pages only hosts static files, so it cannot run `server.js`. To run it online:

1. Push `index.html`, `server.js` and `package.json` to your GitHub repo.
2. Create a free account on https://render.com, choose **New → Web Service**, and connect the repo.
3. Set **Build command** to `npm install` (or leave it empty) and **Start command** to `npm start`.
4. Render gives you a public URL such as `https://stream-cipher-lab.onrender.com`. Open it to see the lab running on a real server. (Free plans sleep when idle, so the first load can take about a minute.)

## 8. Troubleshooting

- `'node' is not recognized`: close and reopen the terminal after installing Node, or restart the computer.
- `EADDRINUSE`: the port is already used. Stop the other server or use another `PORT`.
- Page shows "index.html not found": `server.js` and `index.html` must be in the same folder.
- Changed `server.js` but nothing changed: stop with Ctrl + C and run `node server.js` again.

## Note

This is an educational project. The toy cipher is insecure on purpose. Never use it for real data.
