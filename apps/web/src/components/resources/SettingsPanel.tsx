"use client";

import { Cpu, Database, Monitor, Moon, Palette, Save, Sun, Trash2, Info } from "lucide-react";
import { useTheme } from "next-themes";
import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { AlgorithmSelect, ErrorState, Panel, StatusPill, type AlgorithmOption } from "@/components/lz";
import { Segmented } from "@/components/research/Segmented";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, isApiError } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import type {
  DeletedCountResponse,
  DemoDeleteResponse,
  DemoSeedResponse,
  KemAlgorithm,
  Settings,
  SignatureAlgorithm,
} from "@/lib/api/types";
import { formatBytesHuman, formatInt } from "@/lib/format";
import { useMounted } from "@/lib/hooks";

const KEMS: KemAlgorithm[] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
const SIGNATURES: SignatureAlgorithm[] = [
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-128f",
  "SLH-DSA-SHA2-192s",
  "SLH-DSA-SHA2-192f",
  "SLH-DSA-SHA2-256s",
  "SLH-DSA-SHA2-256f",
  "SLH-DSA-SHAKE-128s",
  "SLH-DSA-SHAKE-128f",
  "SLH-DSA-SHAKE-192s",
  "SLH-DSA-SHAKE-192f",
  "SLH-DSA-SHAKE-256s",
  "SLH-DSA-SHAKE-256f",
  "RSA-PSS-3072",
  "ECDSA-P256",
  "Ed25519",
];

const RETENTION_MIN = 1;
const RETENTION_MAX = 3650;

function sameSettings(a: Settings, b: Settings) {
  return (
    a.retention_days === b.retention_days &&
    a.persist_scan_history === b.persist_scan_history &&
    a.default_kem === b.default_kem &&
    a.default_signature === b.default_signature &&
    a.reveal_secrets === b.reveal_secrets
  );
}

/* ------------------------------------------------------------------ */

function PreferencesForm() {
  const caps = useCapabilities();
  const [saved, setSaved] = useState<Settings | null>(null);
  const [draft, setDraft] = useState<Settings | null>(null);
  const [retentionText, setRetentionText] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [readOnly, setReadOnly] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let live = true;
    api
      .get<Settings>("/settings")
      .then((s) => {
        if (!live) return;
        setSaved(s);
        setDraft(s);
        setRetentionText(String(s.retention_days));
      })
      .catch((e) => live && setError(e));
    return () => {
      live = false;
    };
  }, [attempt]);

  const publicMode = caps.data?.app.mode === "public";
  const revealAllowed = caps.data?.features.reveal_secrets ?? true;
  const revealDisabled = publicMode || !revealAllowed;

  const kemOptions: AlgorithmOption<KemAlgorithm>[] = useMemo(
    () =>
      KEMS.map((id) => {
        const a = caps.data?.algorithms.find((x) => x.id === id);
        return { value: id, description: a?.standard, disabled: a ? !a.available : false };
      }),
    [caps.data],
  );
  const sigOptions: AlgorithmOption<SignatureAlgorithm>[] = useMemo(
    () =>
      SIGNATURES.map((id) => {
        const a = caps.data?.algorithms.find((x) => x.id === id);
        const pqc = /^(ML|SLH)-DSA/.test(id);
        return { value: id, group: pqc ? "Post-quantum" : "Classical", disabled: caps.data ? !a?.available : false };
      }),
    [caps.data],
  );

  const retentionValid = (() => {
    const n = Number(retentionText);
    return retentionText.trim() !== "" && Number.isInteger(n) && n >= RETENTION_MIN && n <= RETENTION_MAX;
  })();
  const dirty = saved && draft ? !sameSettings(saved, draft) : false;

  const retry = useCallback(() => {
    setError(null);
    setSaved(null);
    setAttempt((n) => n + 1);
  }, []);

  if (error) return <ErrorState title="Could not load settings" error={error} onRetry={retry} />;
  if (!saved || !draft) {
    return (
      <Panel title="Preferences">
        <div className="space-y-3" aria-hidden>
          <Skeleton className="h-10 rounded-xl" />
          <Skeleton className="h-10 rounded-xl" />
          <Skeleton className="h-10 rounded-xl" />
        </div>
      </Panel>
    );
  }

  const set = <K extends keyof Settings>(key: K, value: Settings[K]) => setDraft((d) => (d ? { ...d, [key]: value } : d));

  async function save() {
    if (!draft || !retentionValid || saving) return;
    const previous = saved;
    const next = draft;
    setSaving(true);
    setReadOnly(null);
    setSaved(next); // optimistic
    try {
      const confirmed = await api.put<Settings>("/settings", next);
      if (confirmed && typeof confirmed === "object") {
        setSaved(confirmed);
        setDraft(confirmed);
        setRetentionText(String(confirmed.retention_days));
      }
      toast.success("Settings saved");
    } catch (e) {
      setSaved(previous);
      if (isApiError(e) && (e.status === 403 || e.code === "disabled_in_public_mode")) {
        setReadOnly("Settings cannot be changed in public mode. Run LatticeZero locally to change them.");
        toast.error("Settings are read-only in public mode.");
      } else {
        toast.error(isApiError(e) ? e.message : "Settings were not saved. Try again.");
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="Preferences" description="How scan history is kept and which algorithms the labs preselect." icon={Save}>
      <form
        className="space-y-6"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        {readOnly ? (
          <p role="alert" className="flex items-start gap-2 rounded-xl border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning">
            <Info className="mt-0.5 size-4 shrink-0" aria-hidden />
            {readOnly}
          </p>
        ) : null}

        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="retention">Retention (days)</Label>
            <Input
              id="retention"
              type="number"
              inputMode="numeric"
              min={RETENTION_MIN}
              max={RETENTION_MAX}
              value={retentionText}
              aria-invalid={!retentionValid || undefined}
              aria-describedby="retention-hint"
              className="h-11 font-mono tabular sm:h-10"
              onChange={(e) => {
                setRetentionText(e.target.value);
                const n = Number(e.target.value);
                if (Number.isInteger(n) && n >= RETENTION_MIN && n <= RETENTION_MAX) set("retention_days", n);
              }}
            />
            <p id="retention-hint" className={retentionValid ? "text-sm text-muted-foreground" : "text-sm text-danger"}>
              {retentionValid
                ? "Scan results older than this are removed. 1 to 3650 days."
                : `Enter a whole number from ${RETENTION_MIN} to ${formatInt(RETENTION_MAX)}.`}
            </p>
          </div>

          <div className="flex items-start justify-between gap-4 rounded-2xl border bg-surface-2/50 p-4">
            <div className="space-y-1">
              <Label htmlFor="persist">Keep scan history</Label>
              <p id="persist-hint" className="text-sm text-muted-foreground">
                Store finished scans so you can reopen them and compare. Turn off to keep nothing after a scan.
              </p>
            </div>
            <Switch
              id="persist"
              checked={draft.persist_scan_history}
              onCheckedChange={(v) => set("persist_scan_history", v)}
              aria-describedby="persist-hint"
            />
          </div>

          <AlgorithmSelect
            label="Default KEM"
            options={kemOptions}
            value={draft.default_kem}
            onValueChange={(v) => set("default_kem", v)}
            description="Preselected in the encryption lab."
          />
          <AlgorithmSelect
            label="Default signature algorithm"
            options={sigOptions}
            value={draft.default_signature}
            onValueChange={(v) => set("default_signature", v)}
            description="Preselected in the signatures lab."
          />
        </div>

        <div className="flex items-start justify-between gap-4 rounded-2xl border bg-surface-2/50 p-4">
          <div className="space-y-1">
            <Label htmlFor="reveal">Reveal secrets in the lab</Label>
            <p id="reveal-hint" className="max-w-[65ch] text-sm text-muted-foreground">
              {revealDisabled
                ? "Unavailable in public mode. Shared secrets and private keys are never revealed on a shared deployment."
                : "Lets the labs show raw shared secrets for teaching. Keep it off on a screen others can see."}
            </p>
          </div>
          <Switch
            id="reveal"
            checked={revealDisabled ? false : draft.reveal_secrets}
            disabled={revealDisabled}
            onCheckedChange={(v) => set("reveal_secrets", v)}
            aria-describedby="reveal-hint"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" size="lg" className="min-h-11 px-5" disabled={!dirty || !retentionValid || saving}>
            <Save className="size-4" aria-hidden />
            Save changes
          </Button>
          {dirty ? (
            <Button
              type="button"
              variant="ghost"
              className="min-h-11"
              onClick={() => {
                setDraft(saved);
                setRetentionText(String(saved.retention_days));
              }}
            >
              Discard
            </Button>
          ) : (
            <p className="text-sm text-muted-foreground">No unsaved changes.</p>
          )}
        </div>
      </form>
    </Panel>
  );
}

/* ------------------------------------------------------------------ */

function AppearancePanel() {
  const { theme, setTheme } = useTheme();
  const mounted = useMounted();
  return (
    <Panel title="Appearance" icon={Palette} description="Dark is the default.">
      <div className="space-y-4">
        <Segmented
          label="Theme"
          value={mounted ? (theme ?? "system") : "dark"}
          onValueChange={(v) => setTheme(v)}
          options={[
            { value: "dark", label: (<><Moon className="size-4" aria-hidden />Dark</>) },
            { value: "light", label: (<><Sun className="size-4" aria-hidden />Light</>) },
            { value: "system", label: (<><Monitor className="size-4" aria-hidden />System</>) },
          ]}
        />
        <p className="max-w-[65ch] text-sm text-muted-foreground">
          Motion follows your operating system. If you turn on &ldquo;reduce motion&rdquo; in system settings, animations and transitions in
          LatticeZero switch to instant changes. There is no separate setting here.
        </p>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------------ */

function DataPanel() {
  const caps = useCapabilities();
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [busy, setBusy] = useState<"purge" | "seed" | "unseed" | null>(null);
  const demoEnabled = caps.data?.features.demo_data ?? false;

  async function run<T>(key: "purge" | "seed" | "unseed", fn: () => Promise<T>, done: (r: T) => string) {
    setBusy(key);
    try {
      toast.success(done(await fn()));
    } catch (e) {
      toast.error(isApiError(e) ? e.message : "The request did not complete. Try again.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <Panel title="Data" icon={Database} description="Everything is stored on this machine.">
      <div className="space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="max-w-[60ch] space-y-1">
            <h3 className="text-base">Delete all scan history</h3>
            <p className="text-sm text-muted-foreground">Removes every saved scan except demo data. Benchmarks and settings are kept. This cannot be undone.</p>
          </div>
          <Button type="button" variant="destructive" className="min-h-11" onClick={() => setConfirmOpen(true)} disabled={busy !== null}>
            <Trash2 className="size-4" aria-hidden />
            Delete scan history
          </Button>
        </div>

        {demoEnabled ? (
          <div className="flex flex-wrap items-start justify-between gap-3 border-t pt-5">
            <div className="max-w-[60ch] space-y-1">
              <h3 className="text-base">Demo data</h3>
              <p className="text-sm text-muted-foreground">
                Fills the dashboard with sample scans and benchmarks so you can explore. Demo rows are labelled everywhere and use
                <span className="font-mono"> *.demo.invalid</span> hosts. They are not real measurements.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="outline"
                className="min-h-11"
                disabled={busy !== null}
                onClick={() => run("seed", () => api.post<DemoSeedResponse>("/demo/seed"), (r) => `Loaded ${formatInt(r.seeded)} demo records`)}
              >
                Load demo data
              </Button>
              <Button
                type="button"
                variant="outline"
                className="min-h-11"
                disabled={busy !== null}
                onClick={() => run("unseed", () => api.del<DemoDeleteResponse>("/demo"), (r) => `Removed ${formatInt(r.deleted)} demo records`)}
              >
                Remove demo data
              </Button>
            </div>
          </div>
        ) : null}
      </div>

      <Dialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <DialogContent className="rounded-[20px]">
          <DialogHeader>
            <DialogTitle>Delete all scan history?</DialogTitle>
            <DialogDescription>
              Every saved scan, finding and readiness result will be removed from this machine. This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="outline" className="min-h-11">
                Keep history
              </Button>
            </DialogClose>
            <Button
              type="button"
              variant="destructive"
              className="min-h-11"
              disabled={busy === "purge"}
              onClick={async () => {
                await run("purge", () => api.del<DeletedCountResponse>("/scans"), (r) => `Deleted ${formatInt(r.deleted)} scans`);
                setConfirmOpen(false);
              }}
            >
              Delete everything
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Panel>
  );
}

/* ------------------------------------------------------------------ */

function EnginePanel() {
  const caps = useCapabilities();
  if (caps.loading) {
    return (
      <Panel title="Engine" icon={Cpu}>
        <Skeleton className="h-40 rounded-2xl" aria-hidden />
      </Panel>
    );
  }
  if (caps.offline || !caps.data) {
    return <ErrorState title="Could not reach the engine" error={caps.error} onRetry={() => void caps.refresh()} />;
  }
  const c = caps.data;
  return (
    <Panel title="Engine" icon={Cpu} description="What this installation can do, as reported by the engine.">
      <div className="space-y-6">
        <dl className="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
          <Fact k="Mode" v={<StatusPill tone={c.app.mode === "public" ? "warning" : "success"}>{c.app.mode}</StatusPill>} />
          <Fact k="Processing" v={c.processing} mono />
          <Fact k="LatticeZero" v={c.app.version} mono />
          <Fact k="Scanner" v={c.app.scanner_version} mono />
          <Fact k="TLS lab OpenSSL" v={c.tls.available ? c.tls.openssl : "Unavailable"} mono />
          <Fact k="Hybrid TLS groups" v={c.tls.groups.filter((g) => /MLKEM/.test(g)).join(", ") || "None"} mono />
        </dl>

        <div>
          <h3 className="mb-2 text-base">Providers</h3>
          <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {c.providers.map((p) => (
              <li key={p.id} className="flex items-center justify-between gap-3 rounded-xl border bg-surface-2/50 px-3 py-2 text-sm">
                <span className="min-w-0">
                  <span className="block font-medium">{p.name}</span>
                  <span className="block truncate font-mono text-xs text-muted-foreground">{p.version}</span>
                </span>
                <StatusPill tone={p.available ? "success" : "danger"}>{p.available ? "Available" : "Unavailable"}</StatusPill>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h3 className="mb-2 text-base">Limits</h3>
          <dl className="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
            <Fact k="Message size" v={formatBytesHuman(c.limits.max_message_bytes)} mono />
            <Fact k="File size" v={formatBytesHuman(c.limits.max_file_bytes)} mono />
            <Fact k="Benchmark iterations" v={formatInt(c.limits.max_bench_iterations)} mono />
            <Fact k="Scans per minute" v={formatInt(c.limits.scan_rate_per_minute)} mono />
          </dl>
        </div>

        <div>
          <h3 className="mb-2 text-base">Algorithms</h3>
          <div className="scrollbar-thin max-h-96 overflow-auto rounded-2xl border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Algorithm</TableHead>
                  <TableHead scope="col">Category</TableHead>
                  <TableHead scope="col">Provider</TableHead>
                  <TableHead scope="col">Availability</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {c.algorithms.map((a) => (
                  <TableRow key={a.id}>
                    <TableHead scope="row" className="font-mono font-medium whitespace-nowrap text-foreground">
                      {a.id}
                    </TableHead>
                    <TableCell>{a.category.replace("_", " ")}</TableCell>
                    <TableCell className="font-mono text-xs">{a.provider}</TableCell>
                    <TableCell>
                      <StatusPill tone={a.available ? "success" : "neutral"}>{a.available ? "Available" : "Not available"}</StatusPill>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      </div>
    </Panel>
  );
}

function Fact({ k, v, mono }: { k: string; v: React.ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-muted-foreground">{k}</dt>
      <dd className={mono ? "mt-0.5 font-mono break-words tabular" : "mt-1"}>{v}</dd>
    </div>
  );
}

export function SettingsPanel() {
  return (
    <div className="space-y-6">
      <PreferencesForm />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <AppearancePanel />
        <DataPanel />
      </div>
      <EnginePanel />
    </div>
  );
}
