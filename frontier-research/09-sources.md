# 09 — Master Bibliography & Sources

Canonical references across academic papers, open-source tools, commercial teardowns, threat-intelligence reports, and Rust ecosystem crates.

---

## 1. Academic Papers (Program Analysis, MBA, CFG Structuring, VM Devirtualization, Verification, Benchmarks)

- **TAJS:** Jensen, Møller, Thiemann, *Type Analysis for JavaScript*, SAS 2009 (<https://github.com/cs-au-dk/TAJS>); Andreasen & Møller, OOPSLA 2014.
- **JISET / ESMeta:** Park, An, Youn, Kim, Ryu, *JISET: JavaScript IR-based Semantics Extraction Toolchain*, ASE 2020; *ESMeta*, OOPSLA/ASE 2022–2025 (<https://github.com/es-meta/esmeta>).
- **JSAI:** Kashyap et al., *JSAI: Designing a Sound, Configurable, and Efficient Static Analyzer for JavaScript*, ACM FSE 2014 (<https://doi.org/10.1145/2635868.2635904>).
- **Mopsa:** Monat, Ouadjaout, Miné, *Static Type Analysis by Abstract Interpretation of Python Programs*, ECOOP 2020 (<https://gitlab.com/mopsa/mopsa-analyzer>).
- **Reference String Domains:** Amadini, Gange, Schachte, Søndergaard, Stuckey, *Reference Abstract Domains and Applications to String Analysis*, 2018.
- **Jelly:** Møller et al., *Jelly: Static Analysis for JavaScript and TypeScript*, 2023–2025 (<https://github.com/cs-au-dk/jelly>).
- **SAFE-Deobs:** Herrera, *Optimizing Away JavaScript Obfuscation*, IEEE SCAM 2020 (<https://arxiv.org/abs/2009.09170>).
- **JSIMPLIFIER:** Zhou, Ying, Chai, Wang, *From Obfuscated to Obvious: A Comprehensive JavaScript Deobfuscation Tool for Security Analysis*, NDSS 2026 (<https://arxiv.org/abs/2512.14070>, <https://github.com/XingTuLab/JSIMPLIFIER>).
- **CASCADE:** Jiang, Kovuri, Tao, Tan, *CASCADE: LLM-powered JavaScript Deobfuscator at Google*, arXiv 2025/2026 (<https://arxiv.org/abs/2507.17691>).
- **MultiSE / ExpoSE:** Sen et al., ESEC/FSE 2014; Loring, Mitchell, Kinder, *ExpoSE: Practical Symbolic Execution of Standalone JavaScript*, ACM SPIN 2017 (<https://github.com/ExpoSEJS/ExpoSE>).
- **JaVerT 2.0 / Gillian:** Santos, Maksimović, Gardner et al., POPL 2019, PLDI 2020, POPL 2022.
- **MBA-Blast:** Liu, Shen, Ming, Zheng, Li, Xu, *MBA-Blast: Unveiling and Simplifying Mixed Boolean-Arithmetic Obfuscation*, USENIX Security 2021 (<https://www.usenix.org/conference/usenixsecurity21/presentation/liu-binbin>).
- **SiMBA & GAMBA:** Reichenwallner & Meerwald-Stadler, *Efficient Deobfuscation of Linear Mixed Boolean-Arithmetic Expressions*, ACM CheckMATE 2022 (<https://arxiv.org/abs/2209.06335>); *Simplification of General Mixed Boolean-Arithmetic Expressions: GAMBA*, IEEE EuroS&PW 2023 (<https://arxiv.org/abs/2305.06763>).
- **Arybo:** Guinet, Eyrolles, Videau, GreHack 2016 (<https://hal.science/hal-01390528>).
- **NeuReduce:** Feng et al., *NeuReduce: Reducing Mixed Boolean-Arithmetic Expressions by Recurrent Neural Network*, Findings of EMNLP 2020 (<https://aclanthology.org/2020.findings-emnlp.56/>).
- **`egg` / `egglog`:** Willsey et al., *egg: Fast and Extensible Equality Saturation*, POPL 2021 (<https://github.com/egraphs-good/egg>); Zhang et al., *egglog: Better Together*, PLDI 2023 (<https://github.com/egraphs-good/egglog>).
- **ProMBA & Scrambler:** Lee, Lee, Cho, Lee, *ProMBA*, ACM TOSEM 2026 (<https://doi.org/10.1145/3757753>); Lee, An, Cho, *Scrambler*, arXiv 2026 (<https://arxiv.org/abs/2603.03624>).
- **Cranelift `aegraphs`:** Fallin, *ægraphs: Acyclic E-graphs for Efficient Optimization in a Production Compiler*, PLDI 2023 (<https://doi.org/10.1145/3591255>).
- **Linux eBPF `tnum`:** Vishwanathan, Shachnai, Narayana, Nagarakatte, *Sound, Precise, and Fast Abstract Interpretation with Tristate Numbers*, IEEE/ACM CGO 2022 (<https://arxiv.org/abs/2105.05398>).
- **LOOP / Backward-Bounded DSE / Anti-Symbolic:** Ming et al., ACM CCS 2015 (<https://doi.org/10.1145/2810103.2813617>); Bardin, David, Marion, IEEE S&P 2017 (<https://doi.org/10.1109/SP.2017.36>); Ollivier et al., ACSAC 2019.
- **Phoenix / Dream / Dream++ / Rev.ng Comb / SAILR:** Schwartz et al., USENIX Security 2013; Yakdan et al., NDSS 2015 & IEEE S&P 2016; Gussoni et al., ASIA CCS 2020 (<https://doi.org/10.1145/3320269.3384766>); Basque et al., USENIX Security 2024.
- **Beyond Relooper & Node Splitting:** Ramsey, *Beyond Relooper*, ICFP 2022 (<https://doi.org/10.1145/3547621>); Janssen & Corporaal, ACM TOPLAS 1997 (<https://doi.org/10.1145/267959.269971>).
- **CFF Abstract Interpretation & Trace Synthesis:** Baek & Lee, *Deobfuscation of Control Flow Flattening Based on Abstract Interpretation*, IEEE TSE 2026 (<https://doi.org/10.1109/TSE.2026.3659437>); Mariano et al., OOPSLA 2024 (<https://doi.org/10.1145/3689789>).
- **VM Devirtualization:** Rolles, USENIX WOOT 2009; Bonfante et al. (*CoDisasm*), CCS 2015; Blazytko et al. (*Syntia*), USENIX Security 2017; Salwan, Bardin, Potet (*Symbolic Deobfuscation*), DIMVA 2018; Xu et al. (*VMHunt*), CCS 2018; David et al. (*QSynthesis*), 2020 (<https://github.com/quarkslab/qsynthesis>); Menguy et al. (*Xyntia*), CCS 2021; Schloegel et al. (*Loki*), USENIX Security 2022; Sudhir et al. (*Pushan*), arXiv 2026 (<https://arxiv.org/abs/2603.18355>); Kilger, Auer, Andreas (*VMSpec*), arXiv 2026 (<https://arxiv.org/abs/2610.29566>).
- **Verification & Benchmarks:** Lopes et al. (*Alive2*), PLDI 2021 (<https://doi.org/10.1145/3453483.3454030>); Kwon et al. (*TurboTV*), ICSE 2024 (<https://arxiv.org/abs/2311.02895>); Barrière, Pit-Claudel et al. (JS Regex Verification), POPL 2026; Chen, Jin, Lin (*JsDeObsBench*), CCS 2025 (<https://arxiv.org/abs/2506.20170>, <https://github.com/Ch3nYe/JsDeObsBench>); Bhuiyan et al. (*SecBench.js*), ICSE 2023 (<https://arxiv.org/abs/2302.04631>); Romano et al. (*Wobfuscator*), IEEE S&P 2022.

---

## 2. Open-Source Deobfuscators, Unbundlers & Binary/IR Tools

- **JS Deobfuscators:** `webcrack` (<https://github.com/j4k0xb/webcrack>), `synchrony` (<https://github.com/relative/synchrony>), `REstringer` & `flAST` (<https://github.com/HumanSecurity/restringer>, <https://github.com/HumanSecurity/flast>), `obfuscator-io-deobfuscator` (<https://github.com/ben-sb/obfuscator-io-deobfuscator>), `kuizuo/js-deobfuscator` (<https://github.com/kuizuo/js-deobfuscator>), `JStillery` (<https://github.com/mindedsecurity/JStillery>), `IlluminateJS` (<https://github.com/geeksonsecurity/IlluminateJS>), `shift-refactor` (<https://github.com/jsoverson/shift-refactor>), `de4js` (<https://github.com/lelinhtinh/de4js>).
- **Unbundlers & Bytecode Tools:** `wakaru` (<https://github.com/pionxzh/wakaru>), `retidy` (<https://github.com/Xmader/retidy>), `webunpack` (<https://github.com/ben-sb/webunpack>), `webpack-unpack` (<https://github.com/goto-bus-stop/webpack-unpack>), `debundle` (<https://github.com/1egoman/debundle>), `unbun` (<https://github.com/can1357/unbun>), `hermes-dec` (<https://github.com/P1sec/hermes-dec>), `hermes-decomp` (<https://github.com/SymbioticSec/hermes-decomp>), `hermes_rs` (<https://github.com/Pilfer/hermes_rs>), `jsc_deobfuscator` (<https://github.com/hasherezade/jsc_deobfuscator>).
- **Binary & Compiler IR Tools:** `D-810` (<https://github.com/eshard/d810>, <https://github.com/zhkl0228/d810>, <https://github.com/w00tzenheimer/d810-ng>), `Triton` (<https://github.com/JonathanSalwan/Triton>), `VTIL-Core` (<https://github.com/vtil-project/VTIL-Core>), `OXC` (<https://github.com/oxc-project/oxc>).

---

## 3. Commercial Anti-Bot & Obfuscator References

- **Anti-Bot Teardowns:** Akamai (`proofofbots/web-re-toolkit`, <https://proofofbots.github.io/akamai-internals/>, `OneWinged-ShunKaido/akamai-xp1m-teardown`, `drakoarmy/akamai-vm-reverse`); PerimeterX (`waterbili/PerimeterX_RE`); Cloudflare Turnstile (`CircuitSavage/cloudflare-turnstile-reversed`, `rythampkhandelwal/Cloudflare-Turnstile-Loader-Reverse`); Kasada (`nullpt.rs` *"Devirtualizing Nike.com's Bot Protection"*); Castle (`yubie-re/castleio-gen`); Arkose (`sofianeelhor/ghostwire`); Imperva (`botswin/Imperva-Privacy-Research`); ThreatMetrix (<https://github.com/ThreatMetrix/js-ast-flatten>).
- **Commercial Obfuscator References:** `Ciarands/jscrambler-deobfuscator`, `0v41n/jsdefender-deobfuscator`, `some-say/JSDefender-Deobfuscator`, `youdie323323/js-confuser-deobfuscator`, <https://js-confuser.com>.

---

## 4. Malware, Browser Extension & Polyglot Threat Intelligence

- **Extensions:** Koi Security & Malwarebytes (*ShadyPanda / DarkSpectre*, *RedDirection*, *GhostPoster*, *FreeVPN.One*); Socket.dev (*MV3 DNR cluster*); DomainTools & Sekoia (*Cyberhaven OAuth cluster*); Guardio Labs (*FakeGPT*); Trustwave SpiderLabs (*Rilide MV3*); Trend Micro (MV3 `offscreen`/`sandbox` abuse).
- **Magecart & Skimmers:** Sansec (*SVG onload double-tap*, *Social-Button SVG `<path>`*, *WebRTC DataChannel Skimmer* Mar 2026, *Surki/Burunduki WebSockets*, *Stripe C2*, *6-Level Nested GTM*, *Sity jQuery*); Akamai (*empty `<img>` & fake GTM skimmers*); Malwarebytes (*EXIF/Favicon/Canvas LSB skimmers*).
- **Supply Chain, Unicode, Esolangs & WASM:** Koi Security / Fluid Attacks / Aikido / Snyk (*GlassWorm* Variation Selectors); Veracode (*`os-info-checker-es6`* PUA); Socket.dev (*StegaBin*, *GlassWASM* TinyGo ChaCha20); MITRE ATT&CK `T1027.018` (<https://attack.mitre.org/techniques/T1027/018/>); Unit 42 (*BeaverTail / Contagious Interview*, *JSFireTruck*); `JScrewIt` (<https://github.com/fasttime/JScrewIt>); `Hieroglyphy` (<https://github.com/alcuadrado/hieroglyphy>); PortSwigger / Gareth Heyes & Corkami (`corkami/mitra`, `Polydet/polyglot-database`, `hackvertor/hackvertor`).

---

## 5. Pure-Rust Ecosystem Crates

- **OXC (`0.158.0`, MIT):** `oxc_parser`, `oxc_semantic` (`cfg`), `oxc_ecmascript`, `oxc_traverse`, `oxc_ast`, `oxc_codegen`, `oxc_minifier` (reference only).
- **E-Graphs, Datalog & Rewriting:** `egglog` (`3.0.0`, MIT), `egg` (`0.11.x`, MIT), `ascent` (`0.8.x`, MIT), `crepe` (`0.2.0`, MIT/Apache-2.0), `cranelift-isle` (Apache-2.0 WITH LLVM-exception).
- **SMT / SAT:** `oxiz` (`0.3.4`, Apache-2.0), `varisat` (`0.2.2`, MIT/Apache-2.0), `bitwuzla` (`0.11.0`, MIT), `z3` (`0.25.0`, MIT), `rsmt2` (`0.16.x`, MIT/Apache-2.0), `rustsat` (`0.7.x`, MIT).
- **WASM & Sandboxes:** `wasmparser` (`0.263.x`), `wasmprinter` (`0.262.x`), `walrus` (`0.28.x`), `wasmi` (`2.x`, MIT/Apache-2.0), `wasmtime` (`50.x`), `boa_engine` (`0.22.x`, MIT/Unlicense), `rquickjs` (`0.14.0`, MIT).
