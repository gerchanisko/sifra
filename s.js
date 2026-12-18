// Další šifra se odemkne jen správným slovem: jméno souboru i klíč se z něj odvodí.
const ITER = 150000;
const enc = new TextEncoder();

function norm(s) {
  return s.normalize("NFD").toLowerCase().replace(/[^a-z0-9]/g, "");
}

async function kdf(answer, salt, bits) {
  const base = await crypto.subtle.importKey("raw", enc.encode(answer), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: ITER }, base, bits));
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

async function openLevel(answer, fetchFn = fetch) {
  const a = norm(answer);
  if (!a) return null;
  const res = await fetchFn("l/" + hex(await kdf(a, "sifra/slug", 128)) + ".bin");
  if (!res.ok) return null;
  const buf = new Uint8Array(await res.arrayBuffer());
  const key = await crypto.subtle.importKey("raw", await kdf(a, "sifra/key", 256), "AES-GCM", false, ["decrypt"]);
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch (e) {
    return null;
  }
}

// Hráči často napíšou celou rozluštěnou větu: zkusí se celá i každé slovo zvlášť (od konce).
async function openAny(text, fetchFn = fetch) {
  const words = text.split(/\s+/).filter(Boolean).reverse();
  for (const w of [text, ...(words.length > 1 ? words : [])]) {
    const level = await openLevel(w, fetchFn);
    if (level) return { level, hit: w };
  }
  return { level: null, hit: null };
}

if (typeof document !== "undefined") {
  const box = document.getElementById("lvl");
  const input = document.getElementById("a");
  const status = document.getElementById("s");

  document.getElementById("f").addEventListener("submit", async (e) => {
    e.preventDefault();
    status.textContent = "Chvilku…";
    const { level, hit } = await openAny(input.value);
    if (!level) {
      status.textContent = "To není ono. Zkus to znovu.";
      return;
    }
    localStorage.setItem("sifra", hit);
    input.value = "";
    status.textContent = "Správně!";
    box.innerHTML = level.html;
    window.scrollTo(0, 0);
  });

  document.getElementById("reset").addEventListener("click", (e) => {
    e.preventDefault();
    localStorage.removeItem("sifra");
    location.reload();
  });

  const saved = localStorage.getItem("sifra");
  if (saved) openLevel(saved).then((l) => { if (l) box.innerHTML = l.html; });
}

if (typeof module !== "undefined") module.exports = { openLevel, openAny };
