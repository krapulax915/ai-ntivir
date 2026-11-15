# AI-NTIVIR (AI Antivirus) — BETA

[![Build AI-NTIVIR installer](https://github.com/krapulax915/ai-ntivir/actions/workflows/build.yml/badge.svg)](https://github.com/krapulax915/ai-ntivir/actions/workflows/build.yml)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F64%20engines%20clean-brightgreen)](https://www.virustotal.com/gui/file/bf38769c6d012f46c82540d3a1ac6d79352f9773d36ffefcbe47b01371ebb839)

Windows-alapú, Python 3.10 + PyQt5 fejlesztésű antivírus prototípus beépített AI-modellel.
Python-based antivirus prototype with an onboard AI model (ONNX), for Windows 10/11.

> ⚠️ **BETA / oktatási célú prototípus.** Nem helyettesíti a kereskedelmi vírusirtókat.
> Valós idejű védelem tesztelése csak saját felelősségre, tesztgépen.

## Funkciók / Features

- **Többrétegű detektálás**: SHA-256/MD5/SHA-1 szignatúradb (~559 ezer bejegyzés, `signatures/signatures.db`), heurisztikus-entópia és PE-elemzés, ONNX AI-osztályozó (`models/virus_detection_balanced.onnx`), anomália-detektálás
- **Enhanced Quick Scan** (Dashboard és Scan tab): startup registry, rendszerkönyvtárak (mélységkorlátozva), autorun helyek, memóriafolyamatok, böngésző- és temp-könyvtárak — 5 perces kereten belül
- **Real-time protection**: watchdog-alapú fájlfigyelés (Downloads/Desktop/Documents/Temp), Score-alapú automatikus karantén (EICAR-teszt is), tálca-ikon és állapotjelzés
- **Karantén**: teljes tartalommal helyezi át a fájlokat (méret-ellenőrzött copy+delete), SQLite nyilvántartás, visszaállítás/törlés
- **GUI**: PyQt5, Dashboard/Scan/Quarantine/Protection tabok, tálca menü, felugró figyelmeztetés ha a védelem kikapcsol

## Telepítés forrásból / Run from source

```bat
py -3.10 -m pip install -r requirements.txt
py -3.10 main.py --gui --show-gui
```

Szükséges csomagok: PyQt5, numpy, scikit-learn, psutil, watchdog, requests, onnxruntime (opcionális).

## Telepítő / Installer

Lásd `installer/` — PyInstaller + Inno Setup alapú .exe telepítő Windows 10/11-re
(`installer/build_installer.bat`). Az AI-NTIVIR.exe és a telepítő kódaláírt (SignPath).

### Letöltés / Downloads

**[Releases oldal](https://github.com/krapulax915/ai-ntivir/releases)** — itt érhetők el az
aláírt telepítők.

> 🔏 **Code signing: this project uses the [SignPath Foundation](https://signpath.org) for code signing.**
> (A projekt a SignPath Foundation programjának ingyenes, nyílt forráskódú kódaláíró tanúsítványát használja.)
> Privacy policy: [PRIVACY.md](PRIVACY.md)
> VirusTotal (latest signed release, 64 engines): **0 detections** —
> https://www.virustotal.com/gui/file/bf38769c6d012f46c82540d3a1ac6d79352f9773d36ffefcbe47b01371ebb839

A telepítő a **signatures.db-t (180 MB) telepítés közben tölti le** a hivatalos
tükörről, így a telepítőfájl kicsi marad. Internetkapcsolat szükséges a telepítéshez.

**Hivatalos szignatúra-adatbázis tükör (kézi letöltés):**
<https://files.catbox.moe/lkjqct.db>
sha256: `9e890c7177d5ccf307c3d3e4f410bc20b51cd10ad8651f33c951b3ca6b54de4b`
Helye a telepítés után: `C:\Program Files\AI-NTIVIR\signatures\signatures.db`
(app indításkor magától letölti, ha hiányzik)

## 🧠 Modellek — integrált AI/klasszifikátorok

> Az alábbi táblázat és részletek **2026-11-11-i lokális validáció** eredményei
> (ONNX-shape leolvasás, nulla/egy bemenetek, scaler-inspekció, PyTorch
> checkpoint-elemzés). Ahol a korábbi projektdokumentáció („1.txt") más
> értéket állít, azt **„állítás"** jelöléssel különválasztjuk a mért tényektől.

### Áttekintő táblázat

| Modell | Bemenet | Architektúra | Funkció | Futásidejű státusz |
|---|---|---|---|---|
| `enhanced_threat_classifier.onnx` | 50 feat | kis MLP, sigmoid kimenet | fájl-ból fenyegetés-score | **LETILTVA** (v1.0.3 óta) |
| `virus_detection_balanced.onnx` | 128 feat | MLP 128→256→128→64→32→1 | fő fenyegetés-klasszifikátor (config-ban deklarált) | nem töltődik be (árnyékolt) |
| `virus_detection.onnx` | 128 feat | régebbi export, hasonló MLP | korai fenyegetés-klasszifikátor | nem töltődik be |
| `emergency_safe_classifier.onnx` | 50 feat | kis MLP | „biztonságos-oldal” klasszifikátor | nyugalmi (sehol nem hivatkozott) |
| `enhanced_feature_scaler.pkl` | 50 érték | dict-scaler (mean_/scale_) | a 50-fé modellek normalizálása | betöltve (normalizáció **degenerált**) |
| `feature_scaler.pkl` | 128 érték | dict-scaler (valódi scale értékek) | a 128-fé modellek normalizálása | tartalékban |
| `virus_detection.pth` / `_balanced.pth` | — | PyTorch tanító-állapotok | a .onnx-exportok forrás-súlyai | futásidőben nem használt (torch kizárva) |

### Modellről modellre

#### 1. `virus_detection_balanced.onnx` / `virus_detection_balanced.pth` — fő klasszifikátor
- **Funkció**: bináris fenyegetés-osztályozó; a `config.json` (`ai_engine.model_path`) ezt deklarálja fő modellnek.
- **Architektúra** (a `.pth` checkpointból kiolvasva, `BalancedVirusDetectionModel`): 128 → 256 → 128 → 64 → 32 → 1, sigmoid kimenettel (ONNX-ba süttve).
- **Tanítási módszer** (projektdokumentáció szerint): PyTorch MLP; **360 000 minta** (180 000 a saját szignatúradb-ből származtatott „vírus”, 180 000 szintetikus tiszta), 250 epoch; a „balanced” változat a kiegyensúlyozott osztályarány miatt készült.
- **Eredmények**: a `model_metadata.json` **95% pontosság / 0.94 precision / 0.96 recall / 0.95 F1**-et állít (2025-08-26); a `.pth` checkpoint `accuracy = 1.0`-t tartalmaz (tanítóhalmazon — ez tipikusan **túltanítás**-jel). A korábbi jegyzetek ~99,8%-ot említenek.
- **Mért viselkedés** (2026-11-11): nulla-vektor → **0.5698**, teljes-egyek vektor → **1.0000** — a modell a valós, [0,1]-tartományú bemenetekre telít. **Nem töltődik be futásidőben**: a `load_model()` prioritási listája az `enhanced_threat_classifier.onnx`-ot találja először, így ez a modell árnyékolt.

#### 2. `enhanced_threat_classifier.onnx` — a 50-jellemzős „enhanced” modell
- **Funkció**: fenyegetés-score gyors előszűréshez; a `load_model()` prioritási listája miatt **ez az, ami futásidőben ténylegesen betöltődik**.
- **Architektúra**: kis MLP, bemenet `[1, 50]`, sigmoid kimenet (a 50 jellemzőt az `extract_file_features_for_ai` állítja elő: méret/entropia/bágyakoriság/PE-alapok).
- **Tanítási módszer**: a társított scaler (`enhanced_feature_scaler.pkl`) alapján **1000 minta**, sablon-jellemzőkkel; a `scale_` vektor **csupa 1.0** (a scaler sosem volt valódi adatra illesztve).
- **Mért eredmény (2026-11-11, bizonyított)**: **konstans ~0.4256 kimenet MINDEN valós fájlra** (notepad.exe, cmd.exe, saját telepítő és MT4/MT5 telepítők egyaránt — 16 tizedesjegyig azonos); csak tartományon kívüli szintetikus bemenetre reagál (random → 0.92–0.97, teljes-egyek → 0.9993). Ez a konstans a „gyanús” sávba (0.3–0.6) esett, és minden telepítőt hamisan riasztott.
- **Státusz**: **LETILTVA v1.0.3 óta** — a `predict_with_ai_model()` azonnal `None`-t ad (egyszeri logüzenettel), a detektálás a szignatúra-motorra és a szabályalapú elemzőre épül. Újratanításig nem kapcsolható vissza.

#### 3. `virus_detection.onnx` / `virus_detection.pth` — első generáció
- **Funkció**: a legelső fenyegetés-klasszifikátor (128 jellemző).
- **Architektúra** (a `.pth`-ből): 128 → 1024 → 512 → … → 1 — nagyobb MLP, mint a „balanced”.
- **Mért viselkedés**: nulla → 0.5307, teljes-egyek → 1.0000 (telítés, mint a balanced-nél).
- **Státusz**: nem töltődik be; a `.pth` a tanítás forrás-állapota (a `torch` kizárásra került a telepítő-csomagból méret miatt).

#### 4. `emergency_safe_classifier.onnx` — biztonságos-oldali kis modell
- **Funkció**: „ez biztonságos” irányú kis klasszifikátor (50 jellemző).
- **Mért viselkedés**: nulla → 0.1192, egyesek → 0.1824 (alacsony kimenetek, ahogy a neve is jelzi).
- **Státusz**: nyugalmi — futásidőben egyetlen komponens sem hivatkozik rá; a későbbi kétszintű döntésben („veszélyes?” + „biztosan tiszta?”) tervezett hasznosítás.

#### 5. Scalerek — jellemző-normalizálás
- **`enhanced_feature_scaler.pkl`**: dict (mean_/scale_/var_/n_features_in_=50), **n_samples_seen_ = 1000**, `scale_` **csupa 1.0** → sosem illesztették valódi adatra; a normalizáció ezért gyakorlatilag csak eltolás.
- **`feature_scaler.pkl`**: dict (n_features_in_=128), **valódi, illesztett `scale_` értékekkel** — ez a használható scaler, a 128-fé modellekhez.
- Következmény: az 50-fé modell (1.) bemenetei normalizálatlanok maradtak, ami a telítés egyik fő oka.

### Tanítási módszer — összefoglaló (dokumentált állítások)

- A projektcsalád jegyzetei szerint a modellek **PyTorch MLP-ekk** (128→64→32→1 és változatok), **360 000 mintán** tanítva (180 000 a saját szignatúradb-ből származtatott „vírus”, 180 000 szintetikus tiszta), **250 epoch**; jelentett pontosság ~99,8% („balanced” változat: metadata szerint 95% / F1 0.95; checkpoint: 1.0).
- A jelentett értékek **nem függetlenül validáltak**; a 2026-11-11-i lokális mérések (fenti táblázat) a valós fájl-bemenetekre **degenerált/telítő viselkedést** mutattak — ez a különbség dokumentált és a futásidejű döntésekben kezelve.
- Az eredeti tanító-szkriptek (`create_virus_detection_ai_model.py`, `create_balanced_ai_model.py`, `retrain_ai_model.py`, `convert_retrained_model.py`) a projektcsalád archívumában léteznek, **nem részei e repónak**; futásidejű (kísérleti) újratanító-komponensek a `src/ai/` mappában vannak (memória-optimalizálás miatt kikapcsolva).

### Futásidejű döntési réteg (mi van most élesben)

| Réteg | Mit csinál | Miért |
|---|---|---|
| **Szignatúra-motor** | 559 456 hash (MD5/SHA1/SHA256) azonnali egyezés → Score 1.0 → karantén | megbízható, tesztelt (EICAR élesben: észlelés + karantén ✓) |
| **Szabályalapú elemző** (`_fallback_analyze`) | végződés (exe +0.3), >10 MB (+0.2); küszöb: gyanús 0.55 / fenyegetés 0.75 | a letiltott AI-t helyettesíti, karantén-küszöbök a FP-mentességhez kalibrálva |
| **Heurisztika** | statikus tulajdonságok + PE-elemzés, **plafon 0.6** | entrópia önmagában sosem indít karantént (csomagolt telepítők védelme) |
| **AI-pontozás** | **letiltva** (konstans kimenet) | degenerált modell; v0.2-ben valódi adatokon újratanítás |

### v0.2 — AI-újratanítási terv (roadmap)

1. **Valódi minták**: MalwareBazaar/URLhaus feed → jellemzők kinyerése a meglévő 50/128-dim kinyerőkkel (tiszta + kártékony osztályok)
2. **Scaler illesztése**: sklearn `StandardScaler` mentése sklearn-objektumként (nem dict) — a `feature_scaler.pkl` (128) már valódi értékekkel készült, mintaként szolgál
3. **Held-out validáció**: 80/20 felosztás, precision/recall/F1 + hamis-pozitív arány mérése tiszta fájlokon (nem csak tanító-küszöb)
4. **Küszöb-kalibrálás**: az ONNX kimenet RTP-küszöbökre hangolása, majd az AI-réteg fokozatos visszakapcsolása
5. Cél: a modell önállóan is **megkülönböztesse** a tiszta és kártékony fájlokat (jelenleg konstans kimenetet ad) — majd visszakerülhet a futásidejű pontozásba

> 🇬🇧 English version of this section below: [AI Models (English)](#-ai-models-english)

---

## 🧠 AI Models (English)

> The table and details below are the results of **local validation on 2026-11-11**
> (ONNX shape inspection, zero/ones inputs, scaler inspection, PyTorch
> checkpoint analysis). Where earlier project notes claim different values,
> they are labeled as **"claimed"** and kept separate from measured facts.

### Overview

| Model | Input | Architecture | Function | Runtime status |
|---|---|---|---|---|
| `enhanced_threat_classifier.onnx` | 50 feat | small MLP, sigmoid output | per-file threat score | **DISABLED** (since v1.0.3) |
| `virus_detection_balanced.onnx` | 128 feat | MLP 128→256→128→64→32→1 | primary threat classifier (declared in `config.json`) | shadowed, not loaded |
| `virus_detection.onnx` | 128 feat | older export, similar MLP | early threat classifier | not loaded |
| `emergency_safe_classifier.onnx` | 50 feat | small MLP | "safe-side" classifier | dormant (unreferenced) |
| `enhanced_feature_scaler.pkl` | 50 values | dict scaler (mean_/scale_) | normalization for the 50-feature models | loaded (degenerate) |
| `feature_scaler.pkl` | 128 values | dict scaler (real fitted scale values) | normalization for the 128-feature models | spare |
| `virus_detection.pth` / `_balanced.pth` | — | PyTorch training states | source weights of the ONNX exports | unused at runtime (torch excluded) |

### Per-model details

#### 1. `virus_detection_balanced.onnx` / `virus_detection_balanced.pth` — primary classifier
- **Function**: binary threat classifier; declared as the main model in `config.json` (`ai_engine.model_path`).
- **Architecture** (read from the `.pth` checkpoint, class `BalancedVirusDetectionModel`): 128 → 256 → 128 → 64 → 32 → 1, sigmoid output baked into the ONNX export.
- **Training method** (per project documentation): PyTorch MLP; **360,000 samples** (180,000 "malware" derived from the signature DB + 180,000 synthetic benign), 250 epochs; the "balanced" variant was created for balanced class ratios.
- **Results**: `model_metadata.json` claims **95% accuracy / 0.94 precision / 0.96 recall / 0.95 F1** (2025-08-26); the `.pth` checkpoint stores `accuracy = 1.0` (on the training set — typically a sign of overfitting); earlier notes mention ~99.8%.
- **Measured behavior** (2026-11-11): zero vector → **0.5698**, all-ones vector → **1.0000** — the model saturates on real, [0,1]-range inputs. It is **NOT loaded at runtime**: `load_model()`'s priority list finds `enhanced_threat_classifier.onnx` first, so this model is shadowed.

#### 2. `enhanced_threat_classifier.onnx` — the 50-feature "enhanced" model
- **Function**: fast threat pre-scoring; due to `load_model()`'s priority list this is the model that actually loads at runtime.
- **Architecture**: small MLP, input `[1, 50]`, sigmoid output (the 50 features are produced by `extract_file_features_for_ai`: size/entropy/byte frequencies/PE basics).
- **Training method**: per its scaler, **1,000 samples** with template features; the `scale_` vector is **all 1.0** (the scaler was never fitted to real data).
- **Measured result (2026-11-11, verified)**: a **CONSTANT ~0.4256 output for EVERY real file** (notepad.exe, cmd.exe, our own installer and MT4/MT5 installers alike — identical to 16 decimal places); it only reacts to out-of-range synthetic inputs (random → 0.92–0.97, all-ones → 0.9993). That constant fell into the "suspicious" band (0.3–0.6) and flagged every installer as suspicious.
- **Status**: **DISABLED since v1.0.3** — `predict_with_ai_model()` returns `None` immediately (one-time log line); detection runs on the signature engine and the rule-based analyzer. It stays disabled until retrained.

#### 3. `virus_detection.onnx` / `virus_detection.pth` — first generation
- **Function**: the earliest threat classifier (128 features).
- **Architecture** (from the `.pth`): 128 → 1024 → 512 → … → 1 — a larger MLP than the "balanced" one.
- **Measured behavior**: zeros → 0.5307, all-ones → 1.0000 (saturates like the others).
- **Status**: not loaded; the `.pth` is the training source state (`torch` is excluded from the installer bundle for size).

#### 4. `emergency_safe_classifier.onnx` — small "safe-side" model
- **Function**: a "this is safe" direction classifier (50 features).
- **Measured behavior**: zeros → 0.1192, ones → 0.1824 (low outputs, as the name suggests).
- **Status**: dormant — no runtime component references it; planned use in a future two-stage decision ("dangerous?" + "definitely clean?").

#### 5. Scalers — feature normalization
- **`enhanced_feature_scaler.pkl`**: dict (mean_/scale_/var_/n_features_in_=50), **n_samples_seen_ = 1000**, `scale_` is **all 1.0** → never fitted to real data; normalization is effectively a shift only.
- **`feature_scaler.pkl`**: dict (n_features_in_=128) with **real fitted `scale_` values** — this is the usable scaler, for the 128-feature models.
- Consequence: the 50-feature model's inputs were never truly normalized, a main cause of its saturation.

### Training method — summary (documented claims)

- Per the project family's notes, the models are **PyTorch MLPs** (128→64→32→1 and variants) trained on **360,000 samples** (180,000 "malware" derived from the signature DB + 180,000 synthetic benign), **250 epochs**; reported accuracy ~99.8% ("balanced": metadata says 95% / F1 0.95; checkpoint: 1.0).
- The reported values are **not independently validated**; local measurements on 2026-11-11 showed degenerate/saturating behavior on real file inputs — this discrepancy is documented and handled in runtime decisions.
- The original training scripts (`create_virus_detection_ai_model.py`, `create_balanced_ai_model.py`, `retrain_ai_model.py`, `convert_retrained_model.py`) exist in the project family archive, **not in this repository**; experimental runtime retraining components live under `src/ai/` (disabled for memory optimization).

### Runtime decision layer (what is actually live)

| Layer | What it does | Why |
|---|---|---|
| **Signature engine** | 559,456 hashes (MD5/SHA1/SHA256) instant match → Score 1.0 → quarantine | reliable, field-tested (EICAR detected + quarantined live) |
| **Rule-based analyzer** (`_fallback_analyze`) | extension (exe +0.3), >10 MB (+0.2); thresholds: suspicious 0.55 / threat 0.75 | replaces the disabled AI; quarantine thresholds calibrated for FP-freedom |
| **Heuristics** | static properties + PE analysis, **capped at 0.6** | entropy alone never triggers quarantine (protection for packed installers) |
| **AI scoring** | **disabled** (constant output) | degenerate model; retraining planned in v0.2 |

### v0.2 — AI retraining roadmap

1. **Real samples**: MalwareBazaar/URLhaus feeds → features via the existing 50/128-dim extractors (malicious + benign classes)
2. **Fit the scaler**: store an sklearn `StandardScaler` as a real sklearn object (not a dict) — `feature_scaler.pkl` (128) was fitted with real values and serves as a template
3. **Held-out validation**: 80/20 split, precision/recall/F1 + false-positive rate measured on clean files (not just training thresholds)
4. **Threshold calibration**: tune the ONNX output to RTP thresholds, then gradually re-enable the AI layer
5. **Goal**: the model must **distinguish** clean from malicious files on its own (currently a constant output) — then it can return to runtime scoring

## Projektstruktúra

```
main.py                     belépési pont (GUI/tray mód)
enhanced_quick_scan_system.py  Enhanced Quick Scan motor
log_management_system.py    naplózás (PROGRAMDATA\AI_Antivirus\logs)
src/core/                   AI engine, file monitor, karantén
src/detection/              szignatúra-, heurisztika-, anomália-motorok
src/protection/             valós idejű védelem, böngészővédelem
src/gui/                    PyQt5 felület
models/                     ONNX modellek + scalerek → részletes leírás: fenti „Modellek” szekció
signatures/                 signatures.db (Git LFS + telepítéskori letöltés)
docs/                       fejlesztési dokumentáció (HU)
tests/, tools/              tesztek és smoke-check
```

## Licenc

MIT — lásd `LICENSE`.
