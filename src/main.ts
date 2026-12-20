import './style.css';
import {
  curveOrder,
  generateKeyPair,
  hashMessage,
  hex,
  privateKeyToBigInt,
  signRandom,
  textToBytes,
  type CurveName,
  type ECDSAKeyPair,
  type ECDSASignature,
  verify,
} from './ecdsa';
import { demonstrateFullCompromise, recoverKeyFromNonceReuse } from './attack';
import { deterministicNonce, signDeterministic } from './rfc6979';
import {
  TOY,
  allPoints,
  scalarMul,
  toyMod,
  toyRecover,
  toySign,
  toyVerify,
  type ToyMaybePoint,
} from './toycurve';
import { X_MIN, addReal, curveY, type RealPoint } from './realcurve';
import { CITATIONS, GLOSSARY } from './content';
import { mountKeyChallenge } from './student-challenge';
import { readingSectionMarkup, readingSources } from './reading';

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) throw new Error('App root not found');

let activeCurve: CurveName = 'secp256k1';
let exhibit1KeyPair: ECDSAKeyPair | null = null;
let exhibit1LastSignature: ECDSASignature | null = null;
// Edits and newer actions supersede async results already in flight.
let signingPanelVersion = 0;
let compareKeyPair: ECDSAKeyPair | null = null;

const shortHex = (value: bigint | Uint8Array, size = 12): string => {
  const valueHex = hex(value);
  if (valueHex.length <= size * 2) return valueHex;
  return `${valueHex.slice(0, size)}...${valueHex.slice(-size)}`;
};

const fmtPoint = (P: ToyMaybePoint): string => (P === null ? '𝒪 (infinity)' : `(${P.x}, ${P.y})`);

// ---------------------------------------------------------------------------
// Visualization 1: continuous curve y² = x³ + 7 with chord-and-tangent addition
// ---------------------------------------------------------------------------
const VC = { w: 460, h: 320, pad: 16, xCurveMax: 4.2 };
const Q_FIXED: RealPoint = { x: -1, y: curveY(-1) as number };

function renderContinuousCurve(px: number, doubling: boolean): { svg: string; label: string } {
  const py = curveY(px);
  if (py === null) return { svg: '', label: 'P is left of the curve.' };
  const P: RealPoint = { x: px, y: py };
  const Q: RealPoint = doubling ? P : Q_FIXED;
  const res = addReal(P, Q);

  // Sample the curve once; reuse for drawing AND for auto-fitting the viewBox.
  const upperPts: RealPoint[] = [];
  const lowerPts: RealPoint[] = [];
  for (let x = X_MIN; x <= VC.xCurveMax; x += 0.04) {
    const y = curveY(x);
    if (y === null) continue;
    upperPts.push({ x, y });
    lowerPts.push({ x, y: -y });
  }

  // Auto-fit bounds so the result point (P+Q) is ALWAYS on screen.
  const fitPts: RealPoint[] = [...upperPts, ...lowerPts, P, Q, res.third, res.sum];
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const p of fitPts) {
    minX = Math.min(minX, p.x);
    maxX = Math.max(maxX, p.x);
    minY = Math.min(minY, p.y);
    maxY = Math.max(maxY, p.y);
  }
  const padX = (maxX - minX) * 0.07 + 0.3;
  const padY = (maxY - minY) * 0.07 + 0.3;
  minX -= padX;
  maxX += padX;
  minY -= padY;
  maxY += padY;

  const sx = (x: number): number => VC.pad + ((x - minX) / (maxX - minX)) * (VC.w - 2 * VC.pad);
  const sy = (y: number): number => VC.pad + ((maxY - y) / (maxY - minY)) * (VC.h - 2 * VC.pad);
  const poly = (pts: RealPoint[]): string =>
    pts.map((p) => `${sx(p.x).toFixed(1)},${sy(p.y).toFixed(1)}`).join(' ');

  const curvePath = `<polyline points="${poly(upperPts)}" class="vc-curve"/><polyline points="${poly(lowerPts)}" class="vc-curve"/>`;

  // The secant/tangent line spans the visible width.
  const lineY = (x: number): number => res.slope * (x - P.x) + P.y;
  const line = `<line x1="${sx(minX)}" y1="${sy(lineY(minX))}" x2="${sx(maxX)}" y2="${sy(lineY(maxX))}" class="vc-line"/>`;

  // Reflection drop from the third intersection to R = P+Q.
  const drop = `<line x1="${sx(res.third.x)}" y1="${sy(res.third.y)}" x2="${sx(res.sum.x)}" y2="${sy(res.sum.y)}" class="vc-drop"/>`;

  const dot = (p: RealPoint, cls: string) =>
    `<circle cx="${sx(p.x)}" cy="${sy(p.y)}" r="5" class="${cls}"/>`;
  const txt = (p: RealPoint, t: string, dx = 8, dy = -8) =>
    `<text x="${(sx(p.x) + dx).toFixed(1)}" y="${(sy(p.y) + dy).toFixed(1)}" class="vc-text">${t}</text>`;

  const axes = `
    <line x1="${sx(minX)}" y1="${sy(0)}" x2="${sx(maxX)}" y2="${sy(0)}" class="vc-axis"/>
    <line x1="${sx(0)}" y1="${sy(minY)}" x2="${sx(0)}" y2="${sy(maxY)}" class="vc-axis"/>`;

  const svg = `<svg viewBox="0 0 ${VC.w} ${VC.h}" class="viz-svg" role="img"
      aria-label="Curve y squared equals x cubed plus 7. ${doubling ? 'Doubling P.' : 'Adding P and Q.'} The line meets the curve at a third point; its reflection is the sum.">
    ${axes}${curvePath}${line}${drop}
    ${dot(P, 'vc-p')}${txt(P, 'P')}
    ${doubling ? '' : `${dot(Q, 'vc-p')}${txt(Q, 'Q', -18, -8)}`}
    <circle cx="${sx(res.third.x)}" cy="${sy(res.third.y)}" r="4" class="vc-third"/>
    ${dot(res.sum, 'vc-sum')}${txt(res.sum, doubling ? '2P' : 'P+Q', 8, 16)}
  </svg>`;

  const label = doubling
    ? `Doubling: 2P = (${res.sum.x.toFixed(2)}, ${res.sum.y.toFixed(2)}). The tangent at P meets the curve once more; reflect to get 2P.`
    : `P + Q = (${res.sum.x.toFixed(2)}, ${res.sum.y.toFixed(2)}). The line through P and Q meets the curve at a third point; reflect it across the x-axis.`;
  return { svg, label };
}

// ---------------------------------------------------------------------------
// Visualization 2: a distinct finite-field group with 18 affine points (F_17)
// ---------------------------------------------------------------------------
const VD = { size: 340, pad: 22 };
const vdMap = (v: number): number => VD.pad + (v / (TOY.p - 1)) * (VD.size - 2 * VD.pad);

function renderDiscreteField(k: number): { svg: string; label: string } {
  const pts = allPoints();
  const target = scalarMul(k, TOY.G);

  const grid: string[] = [];
  for (let i = 0; i < TOY.p; i += 1) {
    grid.push(
      `<line x1="${vdMap(i)}" y1="${vdMap(0)}" x2="${vdMap(i)}" y2="${vdMap(TOY.p - 1)}" class="vd-grid"/>`,
      `<line x1="${vdMap(0)}" y1="${vdMap(i)}" x2="${vdMap(TOY.p - 1)}" y2="${vdMap(i)}" class="vd-grid"/>`,
    );
  }

  const dots = pts
    .map((p) => `<circle cx="${vdMap(p.x)}" cy="${vdMap(TOY.p - 1 - p.y)}" r="4" class="vd-dot"/>`)
    .join('');

  const gDot = `<circle cx="${vdMap(TOY.G.x)}" cy="${vdMap(TOY.p - 1 - TOY.G.y)}" r="6" class="vd-g"/>`;
  const tDot =
    target === null
      ? ''
      : `<circle cx="${vdMap(target.x)}" cy="${vdMap(TOY.p - 1 - target.y)}" r="8" class="vd-target"/>`;

  const svg = `<svg viewBox="0 0 ${VD.size} ${VD.size}" class="viz-svg" role="img"
      aria-label="The 18 points of y squared equals x cubed plus 2x plus 2 over F17. ${k} times G equals ${fmtPoint(target)}.">
    ${grid.join('')}${dots}${gDot}${tDot}
  </svg>`;
  const label = `${k}·G = ${fmtPoint(target)}. The dots are all 18 points. Multiplying G is easy; finding k from the highlighted point is the hard problem ECDSA relies on.`;
  return { svg, label };
}

// ---------------------------------------------------------------------------
// Interactive toy nonce-reuse attack — every number is hand-checkable
// ---------------------------------------------------------------------------
function renderToyAttack(
  d: number,
  k: number,
  e1: number,
  e2: number,
): { html: string; summary: string } {
  const n = TOY.n;
  const Q = scalarMul(d, TOY.G);

  if (e1 === e2) {
    const msg = 'Pick two different messages: the attack needs distinct hashes e₁ ≠ e₂.';
    return { html: `<p class="status bad">${msg}</p>`, summary: msg };
  }

  let s1: ReturnType<typeof toySign>;
  let s2: ReturnType<typeof toySign>;
  try {
    s1 = toySign(d, e1, k);
    s2 = toySign(d, e2, k);
  } catch (err) {
    const msg = `Degenerate nonce: ${(err as Error).message}. Try another k.`;
    return { html: `<p class="status bad">${msg}</p>`, summary: msg };
  }

  const rec = toyRecover({ r: s1.r, s: s1.s }, e1, { r: s2.r, s: s2.s }, e2);
  if (!rec) {
    const msg = 's₁ = s₂ here, so (s₁−s₂) has no inverse. Change a message hash and retry.';
    return { html: `<p class="status bad">${msg}</p>`, summary: msg };
  }

  // Both captured signatures are checked against the published key Q with the
  // ordinary verify equation — the panel should not assert they are valid.
  const sig1Valid = toyVerify(e1, { r: s1.r, s: s1.s }, Q);
  const sig2Valid = toyVerify(e2, { r: s2.r, s: s2.s }, Q);

  // The payoff claim ("the secret is exposed") is only worth making if the
  // recovered d can actually mint a NEW signature that verifies under Q. Sign a
  // third hash with the recovered key and a fresh nonce, then verify it.
  const forgedHash = toyMod(e1 + e2 + 3, TOY.n);
  let forged: { k: number; r: number; s: number } | null = null;
  let forgeryVerifies = false;
  for (let kf = 1; kf < TOY.n; kf += 1) {
    if (kf === k) continue; // a fresh nonce, not the reused one
    try {
      const sf = toySign(rec.d, forgedHash, kf);
      forged = { k: kf, r: sf.r, s: sf.s };
      forgeryVerifies = toyVerify(forgedHash, { r: sf.r, s: sf.s }, Q);
      break;
    } catch {
      // degenerate nonce for this key; try the next one
    }
  }

  const ok = rec.d === d && rec.k === k && sig1Valid && sig2Valid && forgeryVerifies;
  const summary = ok
    ? `Attack succeeds: recovered private key d = ${rec.d}, matching the real key, and a new signature forged with it verifies under Q.`
    : `Unexpected mismatch: recovered d = ${rec.d}, real d = ${d}.`;

  const html = `
    <div class="toy-out">
      <p class="mono">Public key&nbsp; Q = ${d}·G = <strong>${fmtPoint(Q)}</strong> &nbsp;(published)</p>
      <div class="steps">
        <div class="step-card">
          <h4>Signature 1 &nbsp;<span class="dim">message hash e₁ = ${e1}</span></h4>
          <p class="mono">R = ${k}·G = ${fmtPoint(s1.R)} → r = R.x mod ${n} = <strong>${s1.r}</strong></p>
          <p class="mono">s₁ = k⁻¹·(e₁ + r·d) = ${s1.kInv}·(${e1} + ${s1.r}·${d}) mod ${n} = <strong>${s1.s}</strong></p>
          <p class="mono">verify u₁·G + u₂·Q against r: <strong>${sig1Valid ? 'valid' : 'INVALID'}</strong></p>
        </div>
        <div class="step-card">
          <h4>Signature 2 &nbsp;<span class="dim">message hash e₂ = ${e2}</span></h4>
          <p class="mono">R = ${k}·G = ${fmtPoint(s2.R)} → r = <strong>${s2.r}</strong> &nbsp;<span class="tell">← same r! nonce reused</span></p>
          <p class="mono">s₂ = ${s2.kInv}·(${e2} + ${s2.r}·${d}) mod ${n} = <strong>${s2.s}</strong></p>
          <p class="mono">verify u₁·G + u₂·Q against r: <strong>${sig2Valid ? 'valid' : 'INVALID'}</strong></p>
        </div>
      </div>
      <div class="recover-card">
        <h4>Eve recovers the secret from public values (r, s₁, s₂, e₁, e₂)</h4>
        <p class="mono">k = (e₁−e₂)·(s₁−s₂)⁻¹ = (${rec.eDelta})·(${rec.sDelta})⁻¹ mod ${n} = <strong>${rec.k}</strong></p>
        <p class="mono">d = (s₁·k − e₁)·r⁻¹ = (${s1.s}·${rec.k} − ${e1})·${rec.rInv} mod ${n} = <strong>${rec.d}</strong></p>
      </div>
      <div class="recover-card">
        <h4>Eve forges a brand-new signature with the recovered key</h4>
        ${
          forged
            ? `<p class="mono">Sign a fresh hash e₃ = ${forgedHash} with d = ${rec.d} and a new nonce k′ = ${forged.k} → (r, s) = (${forged.r}, ${forged.s})</p>
        <p class="mono">Verified against the victim's published Q = ${fmtPoint(Q)}: <strong>${forgeryVerifies ? 'accepted' : 'REJECTED'}</strong></p>`
            : `<p class="mono">No non-degenerate nonce available for this key on a 19-point group.</p>`
        }
      </div>
      <p class="badge ${ok ? 'ok' : 'bad'}">${
        ok
          ? `✓ Recovered d = ${rec.d} equals the real private key d = ${d}, and a signature it produced verifies under Q. The secret is fully exposed.`
          : `Unexpected mismatch — recovered d = ${rec.d}, real d = ${d}.`
      }</p>
    </div>`;
  return { html, summary };
}

const readingOwnedCitationIds = new Set([
  'fips186-5',
  'sec1',
  'rfc6979',
  'rfc6979-assumption',
  'fips186-5-deterministic-failure',
  'affine-nonces',
]);
const additionalCitations = CITATIONS.filter((citation) => !readingOwnedCitationIds.has(citation.id));

const html = `
  <nav class="topbar" aria-label="Lab navigation">
    <!-- aria-label is load-bearing: .brand-text is display:none under 720px,
         which would otherwise leave this link with no accessible name. -->
    <a class="brand" href="#main-content" aria-label="ECDSA Forge — skip to main content">
      <span class="brand-mark" aria-hidden="true">⛓</span>
      <span class="brand-text">ECDSA Forge</span>
    </a>
    <ul class="topnav" id="topnav">
      <li><a href="#exhibit-1">Basics</a></li>
      <li><a href="#exhibit-geometry">Geometry</a></li>
      <li><a href="#exhibit-attack">Nonce Attack</a></li>
      <li><a href="#exhibit-rfc">RFC 6979</a></li>
      <li><a href="#exhibit-wild">In the Wild</a></li>
      <li><a href="#exhibit-compare">vs Ed25519</a></li>
      <li><a href="#reference">Reference</a></li>
      <li><a href="#challenge">Challenge</a></li>
    </ul>
  </nav>

  <main class="page" id="main-content" tabindex="-1">
    <div id="sr-live" class="sr-only" role="status" aria-live="polite"></div>
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">ECDSA Forge</h1>
        <p class="cl-hero-sub">Elliptic-Curve Signatures · secp256k1 / P-256 · RFC 6979</p>
        <p class="cl-hero-desc">Generate keys, sign a message, and watch a reused nonce k across two signatures algebraically recover the private key — then swap in RFC 6979 deterministic nonces as the fix.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">ECDSA can authenticate TLS certificates, Bitcoin and Ethereum transactions, SSH sessions, and passkey assertions. A single repeated nonce — from a weak RNG or a bug — has drained real wallets and cracked consoles. Correct deterministic nonce derivation avoids dependence on fresh randomness for each signature. Bugs, faults, and side channels still matter.</p>
      </aside>
    </header>

    <p class="challenge-callout"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></p>

    <section class="exhibit" id="exhibit-1" aria-labelledby="exhibit-1-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Exhibit 1</p>
        <h2 id="exhibit-1-title">What Is ECDSA?</h2>
        <p>Three moves on an elliptic curve: make a key, sign a hash, verify it.</p>
      </div>
      <ol class="how-grid">
        <li><span class="how-k">Keygen</span> Pick a secret scalar <span class="mono">d</span>; publish the point <span class="mono">Q = d·G</span>.</li>
        <li><span class="how-k">Sign</span> Choose a one-time nonce <span class="mono">k</span>; output <span class="mono">r = (k·G).x</span> and <span class="mono">s = k⁻¹(e + r·d)</span>.</li>
        <li><span class="how-k">Verify</span> Recompute the point from <span class="mono">(r, s)</span>, <span class="mono">e</span>, and <span class="mono">Q</span>; accept iff its x-coordinate equals <span class="mono">r</span>.</li>
      </ol>
      <div class="panel-grid">
        <article class="panel">
          <label for="curve-select">Curve</label>
          <select id="curve-select">
            <option value="secp256k1">secp256k1 (Bitcoin, Ethereum)</option>
            <option value="p256">P-256 / secp256r1 (TLS, WebAuthn)</option>
          </select>
          <button id="btn-generate" class="btn">Generate Keypair</button>
          <p class="mono">Private key <span class="sr-only">(kept hidden)</span><span aria-hidden="true">(hidden)</span>: <span id="private-hidden" aria-hidden="true">████████████████</span></p>
          <p class="mono">Public key Q (compressed): <span id="public-key">not generated</span></p>
        </article>

        <article class="panel">
          <label for="msg-sign">Message</label>
          <textarea id="msg-sign" rows="3">Authenticated by Paul Clark</textarea>
          <div class="button-row">
            <button id="btn-sign-random" class="btn">Sign Random</button>
            <button id="btn-sign-det" class="btn safe">Sign Deterministic (RFC 6979)</button>
          </div>
          <p class="mono">Signature (r, s): <span id="sig-view">none</span></p>
          <p class="mono">Raw size: r ∥ s = 64 bytes (512 bits) on a 256-bit curve.</p>
          <button id="btn-verify" class="btn ghost">Verify</button>
          <p id="verify-status" class="status" role="status" aria-live="polite">Awaiting signature</p>
        </article>
      </div>
    </section>

    <section class="exhibit" id="exhibit-geometry" aria-labelledby="exhibit-geometry-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Exhibit 2</p>
        <h2 id="exhibit-geometry-title">The Math You Can See</h2>
        <p>“Multiply a point by d” means add it to itself d times, which double-and-add computes efficiently. Recovering d from G and d·G is the ECDLP. Hardness is an assumption for suitable large subgroups; ECDSA also needs secure hashing, nonce handling and implementation. The toy group below is small enough to search.</p>
      </div>
      <div class="panel-grid">
        <article class="panel">
          <h3>Adding points (over the reals)</h3>
          <p>To add P and Q, draw the line through them, find the third crossing, and reflect over the x-axis. Tangent line when P = Q (doubling).</p>
          <div class="viz" id="viz-continuous"></div>
          <label for="vc-slider">Move P along the curve</label>
          <input type="range" id="vc-slider" min="0.2" max="4" step="0.05" value="2" />
          <label class="inline-check"><input type="checkbox" id="vc-double" /> Double P (show P + P)</label>
          <p class="viz-label" id="vc-label"></p>
        </article>
        <article class="panel">
          <h3>The real thing: a finite field</h3>
          <p>Cryptography uses the same rules over a finite field, so the “curve” is a scatter of points. Here is a toy curve <span class="mono">y² = x³ + 2x + 2 (mod 17)</span> with 18 plotted points and generator <span class="mono">G = (5, 1)</span>.</p>
          <div class="viz" id="viz-discrete"></div>
          <label for="vd-slider">Walk k·G &nbsp;<span class="dim">(scalar multiplication)</span></label>
          <input type="range" id="vd-slider" min="1" max="18" step="1" value="5" />
          <p class="viz-label" id="vd-label"></p>
          <p class="hint">The two panels are different groups: a smooth curve over the real numbers and a small finite-field curve. Their short-Weierstrass addition formulas have the same form, but finite-field division uses a modular inverse. The 18 dots are the affine points; counting the point at infinity 𝒪 gives group order <span class="mono">n = 19</span>, which is prime.</p>
        </article>
      </div>
    </section>

    <section class="exhibit" id="exhibit-attack" aria-labelledby="exhibit-attack-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Exhibit 3</p>
        <h2 id="exhibit-attack-title">The Nonce-Reuse Attack</h2>
        <p>Why reusing the nonce is fatal — shown as algebra you can follow, then run on real 256-bit keys.</p>
      </div>

      <article class="panel math-panel">
        <h3>Why it works: two equations, two unknowns</h3>
        <pre class="math" tabindex="0" role="region" aria-label="Nonce-reuse derivation">Same nonce k, same key d, two messages:
  s₁ = k⁻¹(e₁ + r·d)   ⇒   s₁·k = e₁ + r·d
  s₂ = k⁻¹(e₂ + r·d)   ⇒   s₂·k = e₂ + r·d

Subtract:   (s₁ − s₂)·k = e₁ − e₂
            k = (e₁ − e₂)·(s₁ − s₂)⁻¹            (mod n)

Back-substitute:
            d = (s₁·k − e₁)·r⁻¹                  (mod n)</pre>
        <p>Reusing k forces <span class="mono">r</span> to be identical in both signatures — the public tell — and collapses two unknowns to a solvable linear system.</p>
        <p class="hint"><strong>Distinct is not sufficient.</strong> If two nonces obey a known or feasibly guessed affine relation <span class="mono">k₂ = a·k₁ + b (mod n)</span>, two signatures can also expose <span class="mono">d</span> when the recovery denominator is invertible. This is separate from the exact-reuse equations above and can include non-degenerate same-message cases. See <a href="https://eprint.iacr.org/2025/705" target="_blank" rel="noopener noreferrer">Gilchrist, Buchanan and Finlow-Bates (2025)</a>.</p>
      </article>

      <article class="panel">
        <h3>Try it yourself on the toy curve</h3>
        <p>Every value below is a small integer. Change the inputs and watch the secret <span class="mono">d</span> fall out of public data.</p>
        <!-- The for attributes are required: each label wraps an <output>,
             which is itself a labelable element, so without for= the label
             would bind to the <output> and leave the range with no name. -->
        <div class="toy-controls">
          <label for="toy-d">Private key d = <output id="toy-d-out">7</output>
            <input type="range" id="toy-d" min="1" max="18" step="1" value="7" /></label>
          <label for="toy-k">Reused nonce k = <output id="toy-k-out">11</output>
            <input type="range" id="toy-k" min="1" max="18" step="1" value="11" /></label>
          <label for="toy-e1">Message hash e₁ = <output id="toy-e1-out">5</output>
            <input type="range" id="toy-e1" min="0" max="18" step="1" value="5" /></label>
          <label for="toy-e2">Message hash e₂ = <output id="toy-e2-out">9</output>
            <input type="range" id="toy-e2" min="0" max="18" step="1" value="9" /></label>
        </div>
        <div id="toy-attack-output"></div>
      </article>

      <article class="panel danger real-attack">
        <h3>Now on real 256-bit keys</h3>
        <div class="panel-grid two">
          <div class="mini danger">
            <p class="label">VICTIM</p>
            <h4>Alice</h4>
            <p>Private key: <span id="victim-key" class="censored" role="status" aria-live="polite"><span class="sr-only">hidden</span><span aria-hidden="true">████████████████████████████████</span></span></p>
            <p>Public key: <span id="victim-pub" class="mono">pending...</span></p>
          </div>
          <div class="mini">
            <p class="label">ATTACKER</p>
            <h4>Eve</h4>
            <p>Sees two signatures sharing r, then runs the same modular arithmetic.</p>
            <button id="btn-attack" class="btn danger">Run Full Compromise</button>
          </div>
        </div>
        <ol class="timeline" id="attack-timeline" aria-live="polite">
          <li class="step"><h4>Step 1 · Two signed messages</h4><p id="step1">Waiting...</p></li>
          <li class="step"><h4>Step 2 · Inspect the repeated r</h4><p id="step2">Waiting...</p></li>
          <li class="step"><h4>Step 3 · Recover the nonce k</h4><p id="step3">Waiting...</p></li>
          <li class="step"><h4>Step 4 · Recover the private key d</h4><p id="step4">Waiting...</p></li>
          <li class="step"><h4>Step 5 · Forge a new signature</h4><p id="step5">Waiting...</p></li>
        </ol>
        <details id="attack-detail">
          <summary>Show the full 256-bit values</summary>
          <pre class="math" id="attack-fullnums" tabindex="0" role="region" aria-label="Full recovered values">Run the compromise to populate.</pre>
        </details>
      </article>

      <aside class="history" aria-label="Historical breakages">
        <h3>This has happened, repeatedly</h3>
        <ul>
          <li>Sony PlayStation 3 (2010): a constant nonce in firmware signing exposed the master key.</li>
          <li>Android Bitcoin wallets (2013): weak SecureRandom caused nonce reuse and on-chain theft.</li>
          <li>Debian OpenSSL (2008): broken entropy made keys and nonces guessable at scale.</li>
        </ul>
      </aside>
    </section>

    <section class="exhibit" id="exhibit-rfc" aria-labelledby="exhibit-rfc-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Exhibit 4</p>
        <h2 id="exhibit-rfc-title">RFC 6979 Deterministic Nonces</h2>
        <p>Random nonces are only as safe as the RNG behind them. RFC 6979 derives k from the private key and message hash via HMAC-SHA-256. The same key and message hash reproduce the same nonce and signature. Across distinct message hashes, nonce collisions should be negligibly unlikely under the construction’s assumptions. This implementation follows RFC 6979’s continued HMAC_DRBG sequence, including <a href="https://www.rfc-editor.org/errata/eid3812" target="_blank" rel="noopener noreferrer">verified erratum EID 3812</a> for an <span class="mono">s = 0</span> retry. <a href="https://doi.org/10.6028/NIST.FIPS.186-5" target="_blank" rel="noopener noreferrer">FIPS 186-5 §6.4.1</a> instead specifies failure for deterministic ECDSA when <span class="mono">r = 0</span> or <span class="mono">s = 0</span>, so the lab does not claim that FIPS-specific behavior. A 2026 preprint isolates an additional transcript-security assumption at the known public key; it reports no attack on actual HMAC_DRBG. Determinism does not protect against bugs, fault injection, or side-channel leakage.</p>
      </div>
      <article class="panel">
        <label for="msg-compare">Message for comparison</label>
        <textarea id="msg-compare" rows="2">Nonce discipline is survival.</textarea>
        <div class="button-row">
          <button id="btn-random-sample" class="btn">Sign Random</button>
          <button id="btn-det-sample" class="btn safe">Sign RFC 6979</button>
          <button id="btn-reset-sample" class="btn ghost">Reset Samples</button>
        </div>
        <p class="hint">Sign the same message twice with each method. Random nonces almost certainly give different r in this small sample; RFC 6979 gives the <em>same</em> signature for the same key and message hash. Repeating that identical signature does not supply the distinct equations needed for key recovery.</p>
        <div class="compare-grid">
          <div class="panel-inner">
            <h3>Random nonce output</h3>
            <ul id="random-list" class="sig-list" aria-live="polite"></ul>
          </div>
          <div class="panel-inner safe-frame">
            <h3>RFC 6979 output</h3>
            <ul id="det-list" class="sig-list" aria-live="polite"></ul>
          </div>
        </div>
        <button id="btn-safe-attack" class="btn safe">Try the nonce-reuse attack against RFC 6979</button>
        <p id="safe-attack-status" class="status" role="status" aria-live="polite">No test run yet.</p>
      </article>
    </section>

    <section class="exhibit" id="exhibit-wild" aria-labelledby="exhibit-wild-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Exhibit 5</p>
        <h2 id="exhibit-wild-title">ECDSA In The Wild</h2>
        <p>A daily signature backbone for identity, transport, and money.</p>
      </div>
      <div class="cards">
        <article class="panel"><h3>TLS Certificates (P-256)</h3><p>Many HTTPS certificate chains verify ECDSA signatures; many others are RSA end to end. TLS 1.3 requires support for both.</p></article>
        <article class="panel"><h3>Bitcoin (secp256k1)</h3><p>Legacy and SegWit v0 spends are authorized by ECDSA signatures over transaction data; Taproot (P2TR) spends use Schnorr (BIP-340) on the same curve.</p></article>
        <article class="panel"><h3>Ethereum (secp256k1)</h3><p>An externally owned account authorizes a transaction with a signature. Contract execution and internal calls are consequences of that transaction, not separately signed operations.</p></article>
        <article class="panel"><h3>SSH and Secure Boot</h3><p>Enterprise access and firmware integrity checks rely on signature verification.</p></article>
        <article class="panel"><h3>JWT ES256</h3><p>OIDC and OAuth token verification commonly uses P-256 ECDSA.</p></article>
        <article class="panel"><h3>WebAuthn / Passkeys</h3><p>After user presence or local verification such as a PIN or biometric, the authenticator signs relying-party challenge data. The biometric is not the signature and is not sent to the relying party.</p></article>
      </div>
    </section>

    <section class="exhibit" id="exhibit-compare" aria-labelledby="exhibit-compare-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Exhibit 6</p>
        <h2 id="exhibit-compare-title">ECDSA vs Ed25519</h2>
        <p>Ed25519 derives its secret per-signature nonce deterministically, avoiding the need to supply fresh nonce randomness for each signature.</p>
      </div>
      <article class="panel table-wrap" tabindex="0" role="region" aria-label="ECDSA versus Ed25519 comparison table">
        <table>
          <caption class="sr-only">Comparison of ECDSA (secp256k1), ECDSA (P-256), and Ed25519 across key properties</caption>
          <thead>
            <tr><th scope="col">Property</th><th scope="col">ECDSA (secp256k1)</th><th scope="col">ECDSA (P-256)</th><th scope="col">Ed25519</th></tr>
          </thead>
          <tbody>
            <tr><th scope="row">Private-key input</th><td>32-byte scalar</td><td>32-byte scalar</td><td>32-byte seed</td></tr>
            <tr><th scope="row">Public-key encoding</th><td>SEC 1: 33 compressed / 65 uncompressed bytes</td><td>SEC 1: 33 compressed / 65 uncompressed bytes</td><td>32 bytes</td></tr>
            <tr><th scope="row">Signature size</th><td>~70 DER / 64 raw</td><td>~70 DER / 64 raw</td><td>64 bytes</td></tr>
            <tr><th scope="row">Signing speed</th><td colspan="3">Implementation- and platform-dependent; benchmark the exact stack</td></tr>
            <tr><th scope="row">Deterministic by default</th><td>No (RFC 6979 needed)</td><td>No (RFC 6979 needed)</td><td>Yes</td></tr>
            <tr><th scope="row">Nonce reuse catastrophic</th><td class="warn">Yes</td><td class="warn">Yes</td><td class="warn">Yes if forced across different challenges</td></tr>
            <tr><th scope="row">Malleable signatures</th><td>Yes</td><td>Yes</td><td>No</td></tr>
            <tr><th scope="row">Compatibility examples</th><td>Bitcoin / Ethereum ECDSA</td><td>TLS, JWT, WebAuthn</td><td>SSH and Ed25519 signature protocols</td></tr>
          </tbody>
        </table>
      </article>
      <p class="hint">Key encodings are storage formats, not security-bit counts. <a href="https://www.secg.org/sec1-v2.pdf">SEC 1 §2.3.3</a> defines the point formats; <a href="https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1">RFC 8032 §5.1</a> defines Ed25519. These schemes have roughly 128-bit classical targets under their assumptions; none is post-quantum. <a href="https://arxiv.org/abs/quant-ph/9508027">Shor's discrete-log algorithm</a> applies on a sufficiently capable quantum computer. Quantum computers already exist. Fault tolerance controls errors. Q-Day for a signature scheme would also require the scale and speed to forge signatures for real keys. The compatibility examples are not a recommendation to deploy a classical-only system.</p>
      <p class="hint">Ed25519’s deterministic derivation prevents the usual fresh-RNG nonce failure. If a bug or fault forces reuse of the same secret nonce under one signing key across distinct challenges, the signing scalar can still be recovered. Repeating an identical deterministic signature is a different case.</p>
    </section>

    <section class="exhibit" id="reference" aria-labelledby="reference-title">
      <div class="section-head">
        <p class="exhibit-tag" aria-hidden="true">Reference</p>
        <h2 id="reference-title">Glossary &amp; Sources</h2>
        <p>Every term used above, and the primary standards behind every claim.</p>
      </div>
      <dl class="glossary">
        ${GLOSSARY.map(
          (g) => `<div class="gl-item">
            <dt>${g.term}${g.symbol ? ` <span class="gl-sym mono">${g.symbol}</span>` : ''}</dt>
            <dd>${g.definition}</dd>
          </div>`,
        ).join('')}
      </dl>
      <article class="panel refs">
        <h3>Primary sources</h3>
        <ul class="ref-list">
          ${readingSources().map(
            ({ paper, exhibits, notes }) => `<li data-paper-id="${paper.library}">
              <a href="${paper.doi ? `https://doi.org/${paper.doi}` : paper.url}" target="_blank" rel="noopener noreferrer">${paper.cite}</a>
              <span class="ref-meta">${exhibits.join(' · ')} · Catalog ${paper.library}</span>
              <span class="ref-note">${notes.join(' ')}</span>
            </li>`,
          ).join('')}
        </ul>
        <h3>Additional verified sources</h3>
        <ul class="ref-list">
          ${additionalCitations.map(
            (c) => `<li>
              <a href="${c.url}" target="_blank" rel="noopener noreferrer">${c.title}</a>
              <span class="ref-meta">${c.source} · ${c.year}</span>
              <span class="ref-note">${c.note}</span>
            </li>`,
          ).join('')}
        </ul>
        <h3>Secondary explanation</h3>
        <p><a href="https://ashutoshkumars1ngh.medium.com/explaining-secp256k1-vs-p-256-secp256r1-7de00ce834a9">Ashutoshkumarsingh: Explaining secp256k1 vs P-256</a> (25 January 2026) compares the two curves. Use the primary specifications above for exact encodings and nonce rules; the article's deployment advice predates the December policy changes.</p>
      </article>
    </section>

    <section class="exhibit" id="challenge" aria-label="Challenge"></section>

  </main>

  <section class="lecture-reading" id="lecture-reading" aria-labelledby="lecture-reading-title"></section>

  <footer class="page-footer">
      <p>Related demos:
        <a href="https://systemslibrarian.github.io/crypto-lab-ed25519-forge/" target="_blank" rel="noopener noreferrer">crypto-lab-ed25519-forge</a> ·
        <a href="https://systemslibrarian.github.io/crypto-lab-nonce-lattice/" target="_blank" rel="noopener noreferrer">crypto-lab-nonce-lattice</a> ·
        <a href="https://systemslibrarian.github.io/crypto-lab-rsa-forge/" target="_blank" rel="noopener noreferrer">crypto-lab-rsa-forge</a> ·
        <a href="https://systemslibrarian.github.io/crypto-lab-bitcoin-wallet/" target="_blank" rel="noopener noreferrer">crypto-lab-bitcoin-wallet</a> ·
        <a href="https://systemslibrarian.github.io/crypto-lab-jwt-forge/" target="_blank" rel="noopener noreferrer">crypto-lab-jwt-forge</a>
      </p>
      <p>Educational ECDSA lab — not for production signing. Curve arithmetic by <span class="mono">@noble/curves</span>; ECDSA, the attack, RFC 6979, and the toy curve are implemented from scratch in this repo.</p>
  </footer>
`;

app.innerHTML = html;
{
  const main = app.querySelector('main');
  if (main) mountKeyChallenge(main);
}

const reading = document.getElementById('lecture-reading');
if (!reading) throw new Error('Missing Further reading section.');
reading.innerHTML = readingSectionMarkup();

const redirectLegacyChallengeHash = (): void => {
  if (location.hash !== '#attack-challenge' && location.hash !== '#student-adversary') return;
  history.replaceState(null, '', '#challenge');
  document.getElementById('challenge')?.scrollIntoView({ block: 'start' });
};
redirectLegacyChallengeHash();
window.addEventListener('hashchange', redirectLegacyChallengeHash);

const getById = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element: ${id}`);
  return el as T;
};

const curveSelect = getById<HTMLSelectElement>('curve-select');
const signMessageInput = getById<HTMLTextAreaElement>('msg-sign');
const compareMessageInput = getById<HTMLTextAreaElement>('msg-compare');
const privateHidden = getById<HTMLSpanElement>('private-hidden');
const publicKeyView = getById<HTMLSpanElement>('public-key');
const sigView = getById<HTMLSpanElement>('sig-view');
const verifyStatus = getById<HTMLParagraphElement>('verify-status');
const victimKey = getById<HTMLSpanElement>('victim-key');
const victimPub = getById<HTMLSpanElement>('victim-pub');
const step1 = getById<HTMLParagraphElement>('step1');
const step2 = getById<HTMLParagraphElement>('step2');
const step3 = getById<HTMLParagraphElement>('step3');
const step4 = getById<HTMLParagraphElement>('step4');
const step5 = getById<HTMLParagraphElement>('step5');
const attackFullNums = getById<HTMLPreElement>('attack-fullnums');
const randomList = getById<HTMLUListElement>('random-list');
const detList = getById<HTMLUListElement>('det-list');
const safeAttackStatus = getById<HTMLParagraphElement>('safe-attack-status');

const setStatus = (el: HTMLElement, message: string, cls: 'ok' | 'bad' | 'warn' = 'warn') => {
  el.textContent = message;
  el.className = `status ${cls}`;
};

const ensureCompareKey = (): ECDSAKeyPair => {
  if (!compareKeyPair || compareKeyPair.curve !== activeCurve) {
    compareKeyPair = generateKeyPair(activeCurve);
  }
  return compareKeyPair;
};

signMessageInput.addEventListener('input', () => {
  signingPanelVersion++;
  if (exhibit1KeyPair) {
    setStatus(verifyStatus, exhibit1LastSignature
      ? 'Message changed. Reverify the displayed signature or sign the new message.'
      : 'Sign the current message to create a signature.', 'warn');
  }
});

curveSelect.addEventListener('change', () => {
  signingPanelVersion++;
  activeCurve = curveSelect.value as CurveName;
  exhibit1KeyPair = null;
  exhibit1LastSignature = null;
  compareKeyPair = null;
  privateHidden.textContent = '████████████████';
  publicKeyView.textContent = 'not generated';
  sigView.textContent = 'none';
  setStatus(verifyStatus, `Curve switched to ${activeCurve}. Generate a fresh keypair.`, 'warn');
});

getById<HTMLButtonElement>('btn-generate').addEventListener('click', () => {
  signingPanelVersion++;
  sigView.textContent = 'none';
  exhibit1KeyPair = generateKeyPair(activeCurve);
  exhibit1LastSignature = null;
  publicKeyView.textContent = `${shortHex(exhibit1KeyPair.publicKey)} (${exhibit1KeyPair.publicKey.length} bytes)`;
  privateHidden.textContent = '████████████████████████████████';
  setStatus(verifyStatus, `Keypair generated on ${activeCurve}.`, 'ok');
});

getById<HTMLButtonElement>('btn-sign-random').addEventListener('click', async () => {
  if (!exhibit1KeyPair) {
    setStatus(verifyStatus, 'Generate a keypair first.', 'bad');
    return;
  }
  const message = textToBytes(signMessageInput.value);
  const version = ++signingPanelVersion;
  const signature = await signRandom(message, exhibit1KeyPair);
  if (version !== signingPanelVersion) return;
  exhibit1LastSignature = signature;
  sigView.textContent = `(${shortHex(exhibit1LastSignature.r)}, ${shortHex(exhibit1LastSignature.s)})`;
  setStatus(verifyStatus, 'Signature generated with random nonce.', 'warn');
});

getById<HTMLButtonElement>('btn-sign-det').addEventListener('click', async () => {
  if (!exhibit1KeyPair) {
    setStatus(verifyStatus, 'Generate a keypair first.', 'bad');
    return;
  }
  const message = textToBytes(signMessageInput.value);
  const version = ++signingPanelVersion;
  const signature = await signDeterministic(message, exhibit1KeyPair);
  if (version !== signingPanelVersion) return;
  exhibit1LastSignature = signature;
  sigView.textContent = `(${shortHex(exhibit1LastSignature.r)}, ${shortHex(exhibit1LastSignature.s)})`;
  setStatus(verifyStatus, 'Signature generated with RFC 6979 deterministic nonce.', 'ok');
});

getById<HTMLButtonElement>('btn-verify').addEventListener('click', async () => {
  if (!exhibit1KeyPair || !exhibit1LastSignature) {
    setStatus(verifyStatus, 'Sign something first.', 'bad');
    return;
  }
  const message = textToBytes(signMessageInput.value);
  const version = ++signingPanelVersion;
  const valid = await verify(message, exhibit1LastSignature, exhibit1KeyPair.publicKey, exhibit1KeyPair.curve);
  if (version !== signingPanelVersion) return;
  setStatus(verifyStatus, valid ? '✓ VALID signature' : '✗ INVALID signature', valid ? 'ok' : 'bad');
});

getById<HTMLButtonElement>('btn-attack').addEventListener('click', async () => {
  step1.className = 'status warn';
  step1.textContent = 'Executing attack...';
  const result = await demonstrateFullCompromise(activeCurve);
  victimPub.textContent = shortHex(result.victimKeyPair.publicKey, 18);

  step1.textContent = `Alice signs "${result.message1}" and "${result.message2}" reusing nonce k. sig1=(r=${shortHex(result.sig1.r)}, s1=${shortHex(result.sig1.s)}), sig2=(r=${shortHex(result.sig2.r)}, s2=${shortHex(result.sig2.s)}).`;
  step2.textContent = `Both signatures share the same r = ${shortHex(result.sig1.r)}. In this experiment Alice deliberately reused k. Equal r is a warning sign, not proof of identical nonces by itself: k and −k have the same point x-coordinate.`;

  const e1 = await hashMessage(textToBytes(result.message1), activeCurve);
  const e2 = await hashMessage(textToBytes(result.message2), activeCurve);

  const recovered = await recoverKeyFromNonceReuse(
    result.sig1,
    textToBytes(result.message1),
    result.sig2,
    textToBytes(result.message2),
  );
  if (!recovered) {
    throw new Error('Attack recovery returned null unexpectedly');
  }

  step3.textContent = `k = (e1−e2)·(s1−s2)⁻¹ mod n = ${shortHex(recovered.recoveredNonce, 16)}.`;
  step4.textContent = `d = (s1·k − e1)·r⁻¹ mod n = ${shortHex(privateKeyToBigInt(recovered.recoveredKey), 16)}. This equals Alice's real private key.`;
  step5.textContent = `Eve signs "${result.maliciousMessage}" with the stolen key; verification against Alice's public key returns ${result.forgeryVerifies ? 'TRUE — forgery accepted.' : 'false.'}`;

  const recoveredD = privateKeyToBigInt(recovered.recoveredKey);
  const victimD = privateKeyToBigInt(result.victimKeyPair.privateKey);
  attackFullNums.textContent = [
    `curve            : ${activeCurve}`,
    `n (order)        : ${curveOrder(activeCurve)}`,
    ``,
    `e1 = H("${result.message1}")  : ${e1}`,
    `e2 = H("${result.message2}")  : ${e2}`,
    `r  (shared)      : ${result.sig1.r}`,
    `s1               : ${result.sig1.s}`,
    `s2               : ${result.sig2.s}`,
    ``,
    `recovered k      : ${recovered.recoveredNonce}`,
    `recovered d      : ${recoveredD}`,
    `victim's real d  : ${victimD}`,
    `match            : ${recoveredD === victimD ? '✓ identical — private key fully recovered' : '✗ mismatch'}`,
  ].join('\n');

  victimKey.textContent = hex(result.recoveredPrivateKey);
  victimKey.classList.remove('censored');
  victimKey.classList.add('exposed');
});

getById<HTMLButtonElement>('btn-random-sample').addEventListener('click', async () => {
  const keyPair = ensureCompareKey();
  const message = textToBytes(compareMessageInput.value);
  const sig = await signRandom(message, keyPair);
  const item = document.createElement('li');
  item.textContent = `r=${shortHex(sig.r)}, s=${shortHex(sig.s)}`;
  randomList.prepend(item);
});

getById<HTMLButtonElement>('btn-det-sample').addEventListener('click', async () => {
  const keyPair = ensureCompareKey();
  const message = textToBytes(compareMessageInput.value);
  const k = await deterministicNonce(keyPair.privateKey, message, keyPair.curve);
  const sig = await signDeterministic(message, keyPair);
  const item = document.createElement('li');
  item.textContent = `k=${shortHex(k)}, r=${shortHex(sig.r)}, s=${shortHex(sig.s)}`;
  detList.prepend(item);
});

getById<HTMLButtonElement>('btn-reset-sample').addEventListener('click', () => {
  randomList.innerHTML = '';
  detList.innerHTML = '';
  safeAttackStatus.textContent = 'No test run yet.';
  safeAttackStatus.className = 'status warn';
});

getById<HTMLButtonElement>('btn-safe-attack').addEventListener('click', async () => {
  const keyPair = ensureCompareKey();
  const m1 = textToBytes(`${compareMessageInput.value} / 1`);
  const m2 = textToBytes(`${compareMessageInput.value} / 2`);
  const sig1 = await signDeterministic(m1, keyPair);
  const sig2 = await signDeterministic(m2, keyPair);
  const recovery = await recoverKeyFromNonceReuse(sig1, m1, sig2, m2);
  const n = curveOrder(keyPair.curve);

  if (sig1.r !== sig2.r && recovery === null) {
    setStatus(safeAttackStatus, `Recovery refused in this run: the two deterministic signatures have r1 ≠ r2, so there is no shared nonce for this attack to exploit (n=${shortHex(n, 14)}).`, 'ok');
    return;
  }

  setStatus(safeAttackStatus, 'Unexpected result: investigate deterministic nonce implementation.', 'bad');
});

if (!exhibit1KeyPair) {
  setStatus(verifyStatus, 'Generate a keypair to begin.', 'warn');
}

// One shared, debounced live region so dragging a slider announces a single
// concise summary on pause — not a flood on every tick.
const srLive = getById<HTMLDivElement>('sr-live');
const debounce = <A extends unknown[]>(fn: (...args: A) => void, ms: number) => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return (...args: A) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
};
const announce = debounce((message: string) => {
  srLive.textContent = message;
}, 450);

// --- Visualizations --------------------------------------------------------
const vizContinuous = getById<HTMLDivElement>('viz-continuous');
const vcSlider = getById<HTMLInputElement>('vc-slider');
const vcDouble = getById<HTMLInputElement>('vc-double');
const vcLabel = getById<HTMLParagraphElement>('vc-label');

const drawContinuous = () => {
  const { svg, label } = renderContinuousCurve(Number(vcSlider.value), vcDouble.checked);
  vizContinuous.innerHTML = svg;
  vcLabel.textContent = label;
  announce(label);
};
vcSlider.addEventListener('input', drawContinuous);
vcDouble.addEventListener('change', drawContinuous);
drawContinuous();

const vizDiscrete = getById<HTMLDivElement>('viz-discrete');
const vdSlider = getById<HTMLInputElement>('vd-slider');
const vdLabel = getById<HTMLParagraphElement>('vd-label');

const drawDiscrete = () => {
  const { svg, label } = renderDiscreteField(Number(vdSlider.value));
  vizDiscrete.innerHTML = svg;
  vdLabel.textContent = label;
  announce(label);
};
vdSlider.addEventListener('input', drawDiscrete);
drawDiscrete();

// --- Interactive toy attack ------------------------------------------------
const toyOutput = getById<HTMLDivElement>('toy-attack-output');
const toyD = getById<HTMLInputElement>('toy-d');
const toyK = getById<HTMLInputElement>('toy-k');
const toyE1 = getById<HTMLInputElement>('toy-e1');
const toyE2 = getById<HTMLInputElement>('toy-e2');
const toyDOut = getById<HTMLOutputElement>('toy-d-out');
const toyKOut = getById<HTMLOutputElement>('toy-k-out');
const toyE1Out = getById<HTMLOutputElement>('toy-e1-out');
const toyE2Out = getById<HTMLOutputElement>('toy-e2-out');

const drawToyAttack = () => {
  toyDOut.value = toyD.value;
  toyKOut.value = toyK.value;
  toyE1Out.value = toyE1.value;
  toyE2Out.value = toyE2.value;
  const { html: toyHtml, summary } = renderToyAttack(
    Number(toyD.value),
    Number(toyK.value),
    Number(toyE1.value),
    Number(toyE2.value),
  );
  toyOutput.innerHTML = toyHtml;
  announce(summary);
};
[toyD, toyK, toyE1, toyE2].forEach((el) => el.addEventListener('input', drawToyAttack));
drawToyAttack();

// --- RFC 6979 warmup demonstration -----------------------------------------
queueMicrotask(async () => {
  const keyPair = ensureCompareKey();
  const msg = textToBytes(compareMessageInput.value);
  const sig = await signDeterministic(msg, keyPair);
  const check = await signDeterministic(msg, keyPair);
  if (sig.r === check.r && sig.s === check.s) {
    const li = document.createElement('li');
    li.textContent = `Warmup deterministic signature: r=${shortHex(sig.r)}, s=${shortHex(sig.s)}`;
    detList.append(li);
  }
});

// Dark is the only theme. It is pinned with a literal by the boot script in
// index.html before first paint, so there is nothing for this module to set,
// read, or offer a way to change.

// --- Active-section highlighting in the top navigation ---------------------
const navLinks = Array.from(document.querySelectorAll<HTMLAnchorElement>('#topnav a'));
const sectionById = new Map(
  navLinks
    .map((link) => {
      const id = link.getAttribute('href')?.slice(1) ?? '';
      const section = document.getElementById(id);
      return section ? ([section, link] as const) : null;
    })
    .filter((entry): entry is readonly [HTMLElement, HTMLAnchorElement] => entry !== null),
);

if (sectionById.size > 0 && 'IntersectionObserver' in window) {
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        const link = sectionById.get(entry.target as HTMLElement);
        if (!link) continue;
        if (entry.isIntersecting) {
          navLinks.forEach((l) => l.removeAttribute('aria-current'));
          link.setAttribute('aria-current', 'true');
        }
      }
    },
    { rootMargin: '-45% 0px -50% 0px' },
  );
  for (const section of sectionById.keys()) observer.observe(section);
}
