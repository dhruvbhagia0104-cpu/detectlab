import { useEffect, useMemo, useState } from "react";

interface TestResult {
  name: string;
  expect: "alert" | "no alert";
  fired: boolean;
  passed: boolean;
  events: number;
  alerts: unknown;
  sample: Record<string, unknown>[];
  error: string | null;
}
interface RuleInfo {
  id: string;
  title: string;
  description: string;
  level: string;
  status: string;
  file: string;
  logsource: Record<string, string>;
  table: string | null;
  techniques: string[];
  tactics: string[];
  correlation: { type: string; timespan: string; "group-by"?: string[]; condition: Record<string, unknown> } | null;
  falsepositives: string[];
  sigma: string;
  kql: string | null;
  compile_error: string | null;
  tests: TestResult[];
  tests_passed: number;
  tests_total: number;
  healthy: boolean;
}
interface Coverage { technique: string; name: string; tactic: string; rules: string[]; state: "none" | "covered" | "broken" }
interface Report {
  tool_version: string;
  generated_at: string;
  tactics: { id: string; name: string }[];
  summary: {
    rules: number;
    healthy: number;
    tests: number;
    tests_passed: number;
    untested: number;
    techniques_in_scope: number;
    techniques_covered: number;
    load_errors: number;
  };
  rules: RuleInfo[];
  coverage: Coverage[];
  load_errors: { file: string; error: string }[];
}

const LEVEL_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };

function useHash() {
  const [h, setH] = useState(window.location.hash);
  useEffect(() => {
    const on = () => setH(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return h.replace(/^#\/?/, "");
}

export default function App() {
  const [r, setR] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const hash = useHash();

  useEffect(() => {
    fetch("api/report.json", { cache: "no-store" })
      .then((x) => (x.ok ? x.json() : Promise.reject(new Error(`${x.status}`))))
      .then(setR)
      .catch((e) => setError(String(e.message)));
  }, []);

  const ruleId = hash.startsWith("rule/") ? hash.slice(5) : null;
  const rule = r && ruleId ? r.rules.find((x) => x.id === ruleId) : null;

  return (
    <>
      <header className="top">
        <a className="brand" href="#/">
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <rect x="2" y="2" width="7" height="7" className="on" />
            <rect x="11" y="2" width="7" height="7" className="on" />
            <rect x="2" y="11" width="7" height="7" className="on" />
            <rect x="11" y="11" width="7" height="7" className="off" />
          </svg>
          detectlab
        </a>
        {r && (
          <span className="top-meta">
            {r.summary.tests_passed}/{r.summary.tests} tests passing
          </span>
        )}
      </header>
      <main>
        {error && <p className="notice">Couldn't load the report ({error}). Is `detectlab serve` running?</p>}
        {r && (rule ? <RulePage rule={rule} r={r} /> : <Home r={r} />)}
      </main>
    </>
  );
}

/* ------------------------------------------------------------------ home */

function Home({ r }: { r: Report }) {
  const [tech, setTech] = useState<string | null>(null);
  const s = r.summary;
  const allGreen = s.healthy === s.rules && s.load_errors === 0;
  const shown = useMemo(() => {
    const list = tech ? r.rules.filter((x) => x.techniques.some((t) => t === tech || t.startsWith(tech + "."))) : r.rules;
    return [...list].sort((a, b) => Number(a.healthy) - Number(b.healthy) || LEVEL_RANK[a.level] - LEVEL_RANK[b.level]);
  }, [r, tech]);
  const techInfo = tech ? r.coverage.find((c) => c.technique === tech) : null;

  return (
    <>
      <section className="hero">
        <h1>
          {s.techniques_covered} of {s.techniques_in_scope} cloud attack techniques have a tested detection.
        </h1>
        <p className="lede">
          {s.rules} Sigma rules compiled to KQL for Microsoft Sentinel. Every rule is checked against attack logs it must
          catch and normal activity it must ignore{" "}
          {allGreen ? (
            <span className="ok">and all {s.tests} tests pass.</span>
          ) : (
            <span className="bad">
              and {s.tests - s.tests_passed} of {s.tests} tests are failing.
            </span>
          )}
        </p>
      </section>

      <section aria-labelledby="m-h">
        <div className="sec-head">
          <h2 id="m-h">Coverage map</h2>
          <ul className="key" aria-label="Legend">
            <li><span className="sw covered" /> Tested detection</li>
            <li><span className="sw broken" /> Detection with failing tests</li>
            <li><span className="sw none" /> Blind spot</li>
          </ul>
        </div>
        <Matrix r={r} active={tech} onPick={(t) => setTech(tech === t ? null : t)} />
      </section>

      <section aria-labelledby="rl-h" className="rules-sec">
        <div className="sec-head">
          <h2 id="rl-h">{techInfo ? `Rules for ${techInfo.technique} ${techInfo.name}` : "All rules"}</h2>
          {tech && (
            <button className="link" onClick={() => setTech(null)}>
              Show all rules
            </button>
          )}
        </div>
        {techInfo && techInfo.rules.length === 0 ? (
          <p className="gap-note">
            Nothing detects this yet. Add a rule tagged <code>attack.{techInfo.technique.toLowerCase()}</code> under{" "}
            <code>rules/</code> with a <code>.tests.yml</code> next to it.
          </p>
        ) : (
          <ul className="rlist">
            {shown.map((x) => (
              <li key={x.id}>
                <a href={`#/rule/${x.id}`} className={`rrow${x.healthy ? "" : " sick"}`}>
                  <span className={`lvl l-${x.level}`}>{x.level}</span>
                  <span className="r-title">{x.title}</span>
                  <span className="r-table">{x.table}</span>
                  <span className="r-tech">{x.techniques.join(" ")}</span>
                  <span className="r-tests">
                    {x.tests_passed}/{x.tests_total} tests
                  </span>
                </a>
              </li>
            ))}
          </ul>
        )}
      </section>
      {r.load_errors.length > 0 && (
        <section>
          <h2>Rules that failed to load</h2>
          <ul>
            {r.load_errors.map((e) => (
              <li key={e.file}>
                <code>{e.file}</code>: {e.error}
              </li>
            ))}
          </ul>
        </section>
      )}
      <footer className="foot">
        Generated {new Date(r.generated_at).toLocaleString()} by detectlab {r.tool_version}. Coverage is measured against a
        focused set of ATT&amp;CK techniques for Azure, Entra ID, Microsoft 365 and Windows.
      </footer>
    </>
  );
}

function Matrix({ r, active, onPick }: { r: Report; active: string | null; onPick: (t: string) => void }) {
  return (
    <div className="matrix-wrap">
      <div className="matrix" style={{ gridTemplateColumns: `repeat(${r.tactics.length}, minmax(7.2rem, 1fr))` }}>
        {r.tactics.map((t) => {
          const cells = r.coverage.filter((c) => c.tactic === t.id);
          const done = cells.filter((c) => c.state === "covered").length;
          return (
            <div key={t.id} className="col">
              <div className="col-head">
                <span className="col-name">{t.name}</span>
                <span className="col-count">
                  {done}/{cells.length}
                </span>
              </div>
              {cells.map((c) => (
                <button
                  key={c.technique}
                  className={`tile ${c.state}${active === c.technique ? " active" : ""}`}
                  onClick={() => onPick(c.technique)}
                  aria-pressed={active === c.technique}
                  title={`${c.technique} ${c.name}: ${c.rules.length} rule(s)`}
                >
                  <span className="t-id">{c.technique}</span>
                  <span className="t-name">{c.name}</span>
                  {c.rules.length > 0 && <span className="t-n">{c.rules.length}</span>}
                </button>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ rule page */

function RulePage({ rule, r }: { rule: RuleInfo; r: Report }) {
  const names = new Map(r.coverage.map((c) => [c.technique, c.name]));
  return (
    <article className="rule">
      <a href="#/" className="back">
        All rules
      </a>
      <div className="rule-head">
        <span className={`lvl l-${rule.level}`}>{rule.level}</span>
        <h1>{rule.title}</h1>
        <p className="lede">{rule.description}</p>
        <ul className="chips">
          {rule.techniques.map((t) => (
            <li key={t}>
              <a href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`} target="_blank" rel="noreferrer">
                {t} {names.get(t) ?? ""}
              </a>
            </li>
          ))}
          <li className="plain">Table: {rule.table}</li>
          {rule.correlation && (
            <li className="plain">
              Threshold rule: {rule.correlation.type.replace("_", " ")} by {(rule.correlation["group-by"] ?? []).join(", ")}{" "}
              within {rule.correlation.timespan}
            </li>
          )}
        </ul>
      </div>

      <div className="code-pair">
        <CodePane title="Written once, in Sigma" file={rule.file} code={rule.sigma} />
        <CodePane title="Compiled for Sentinel (KQL)" code={rule.kql ?? rule.compile_error ?? ""} copy />
      </div>

      <section className="tests" aria-labelledby="t-h">
        <h2 id="t-h">
          Tests{" "}
          <span className={rule.healthy ? "ok" : "bad"}>
            {rule.tests_passed} of {rule.tests_total} passing
          </span>
        </h2>
        <ul>
          {rule.tests.map((t, i) => (
            <TestRow key={i} t={t} />
          ))}
        </ul>
        {rule.tests_total === 0 && <p className="bad">This rule has no tests, so it won't be deployed.</p>}
      </section>

      {rule.falsepositives.length > 0 && (
        <section>
          <h2>Known false positives</h2>
          <ul className="fps">
            {rule.falsepositives.map((f) => (
              <li key={f}>{f}</li>
            ))}
          </ul>
        </section>
      )}
    </article>
  );
}

function CodePane({ title, code, file, copy }: { title: string; code: string; file?: string; copy?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <figure className="pane">
      <figcaption>
        <span>{title}</span>
        {file && <span className="file">{file}</span>}
        {copy && (
          <button
            className="copy"
            onClick={() => {
              navigator.clipboard?.writeText(code);
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            }}
          >
            {copied ? "Copied" : "Copy KQL"}
          </button>
        )}
      </figcaption>
      <pre>
        <code>{code}</code>
      </pre>
    </figure>
  );
}

function TestRow({ t }: { t: TestResult }) {
  const [open, setOpen] = useState(!t.passed);
  return (
    <li className={`test ${t.passed ? "pass" : "fail"}`}>
      <button className="test-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className="verdict">{t.passed ? "Pass" : "Fail"}</span>
        <span className="t-what">
          {t.expect === "alert" ? "Must alert" : "Must stay quiet"}: {t.name}
        </span>
        <span className="t-ev">
          {t.events} event{t.events === 1 ? "" : "s"}, {t.fired ? "alerted" : "no alert"}
        </span>
      </button>
      {open && (
        <div className="test-body">
          {t.error && <p className="bad">{t.error}</p>}
          <p className="small">
            {t.events > t.sample.length ? `First ${t.sample.length} of ${t.events} log events:` : "Log events:"}
          </p>
          <pre>
            <code>{t.sample.map((e) => JSON.stringify(e)).join("\n")}</code>
          </pre>
        </div>
      )}
    </li>
  );
}
