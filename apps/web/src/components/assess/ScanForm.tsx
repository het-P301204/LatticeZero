"use client";

import { Eye, EyeOff, LoaderCircle, Radar, ShieldQuestion } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useId, useState, type FormEvent } from "react";
import { Inset, Panel } from "@/components/lz/Panel";
import { Reveal } from "@/components/lz/motion";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, isApiError } from "@/lib/api/client";
import type { ScanCreateResponse } from "@/lib/api/types";
import { cn } from "@/lib/utils";

interface FieldErrors {
  target?: string;
  authorized?: string;
  form?: string;
}

export function validateScanForm(target: string, authorized: boolean): FieldErrors {
  const errors: FieldErrors = {};
  const t = target.trim();
  if (!t) errors.target = "Enter a domain or an https URL, for example example.com.";
  else if (/\s/.test(t)) errors.target = "The target cannot contain spaces.";
  if (!authorized) errors.authorized = "Confirm that you are authorised to assess this target.";
  return errors;
}

export function ScanForm() {
  const router = useRouter();
  const uid = useId();
  const [target, setTarget] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [submitting, setSubmitting] = useState(false);
  const [wait, setWait] = useState(0);

  useEffect(() => {
    if (wait <= 0) return;
    const t = setTimeout(() => setWait((w) => w - 1), 1000);
    return () => clearTimeout(t);
  }, [wait]);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    const v = validateScanForm(target, authorized);
    setErrors(v);
    if (v.target || v.authorized) return;
    setSubmitting(true);
    try {
      const res = await api.post<ScanCreateResponse>("/scans", { target: target.trim(), authorized: true });
      router.push(`/assess/scans/${res.id}`);
    } catch (err) {
      if (isApiError(err)) {
        if (err.code === "rate_limited") {
          const secs = err.retryAfter ? Math.ceil(err.retryAfter) : 0;
          setWait(secs);
          setErrors({
            form: secs
              ? `${err.message} You can try again in ${secs} second${secs === 1 ? "" : "s"}.`
              : err.message,
          });
        } else if (err.code === "validation_error" || err.status === 400 || err.status === 422) {
          setErrors({ target: err.message });
        } else {
          setErrors({ form: err.message });
        }
      } else {
        setErrors({ form: "The request did not complete. Check your connection and try again." });
      }
      setSubmitting(false);
    }
  }

  const targetId = `${uid}-target`;
  const authId = `${uid}-auth`;
  const disabled = submitting || wait > 0;

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
      <Reveal delay={0.05}>
        <Panel
          title="Assess a website"
          description="Enter a public domain or https URL. The scan runs from the LatticeZero engine."
          padding="lg"
          className="h-full"
        >
          <form onSubmit={onSubmit} noValidate className="space-y-6">
            <div className="space-y-2">
              <Label htmlFor={targetId} className="text-sm font-medium">
                Target domain or URL
              </Label>
              <Input
                id={targetId}
                name="target"
                inputMode="url"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="example.com"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                aria-invalid={errors.target ? true : undefined}
                aria-describedby={`${targetId}-hint${errors.target ? ` ${targetId}-err` : ""}`}
                className="h-11 px-3 font-mono"
              />
              <p id={`${targetId}-hint`} className="text-sm text-muted-foreground">
                Port 443 is tested. Private, loopback and link-local addresses are rejected.
              </p>
              {errors.target ? (
                <p id={`${targetId}-err`} role="alert" className="text-sm font-medium text-danger">
                  {errors.target}
                </p>
              ) : null}
            </div>

            <div className="space-y-2">
              <div className="flex items-start gap-3">
                <Checkbox
                  id={authId}
                  checked={authorized}
                  onCheckedChange={(c) => setAuthorized(c === true)}
                  aria-invalid={errors.authorized ? true : undefined}
                  aria-describedby={errors.authorized ? `${authId}-err` : undefined}
                  className="mt-1 size-5"
                />
                <Label htmlFor={authId} className="min-h-11 cursor-pointer items-start text-sm leading-relaxed font-normal">
                  I&apos;m authorised to assess this target. I understand the scan opens several TLS connections to it.
                </Label>
              </div>
              {errors.authorized ? (
                <p id={`${authId}-err`} role="alert" className="text-sm font-medium text-danger">
                  {errors.authorized}
                </p>
              ) : null}
            </div>

            {errors.form ? (
              <p role="alert" className="rounded-xl border border-danger/40 bg-danger/8 px-4 py-3 text-sm">
                {errors.form}
              </p>
            ) : null}

            <Button type="submit" size="lg" className="min-h-11 px-5" disabled={disabled} aria-busy={submitting}>
              {submitting ? <LoaderCircle className="animate-spin" aria-hidden /> : <Radar aria-hidden />}
              {submitting ? "Starting scan" : wait > 0 ? `Try again in ${wait} s` : "Start scan"}
            </Button>
          </form>
        </Panel>
      </Reveal>

      <Reveal delay={0.1}>
        <div className="space-y-4">
          <Explainer
            icon={Radar}
            title="What the scan does"
            tone="primary"
            items={[
              "About nine low-impact TLS handshakes: some offer hybrid groups, some classical only, some probe each TLS version.",
              "One HEAD request to read HTTP security headers.",
              "No port scan, no crawling, no exploitation.",
            ]}
          />
          <Explainer
            icon={EyeOff}
            title="What it cannot see"
            items={[
              "The origin server behind a CDN or reverse proxy. You see the edge that answered.",
              "Internal services, other ports, or clients that offer different groups than the scanner.",
            ]}
          />
          <Explainer
            icon={Eye}
            title="How to read the result"
            items={[
              "Results describe the tested conditions only, at the time of the scan.",
              "A hybrid key exchange protects against recorded traffic being decrypted later. It does not make the certificate post-quantum.",
            ]}
          />
          <p className="flex items-start gap-2 px-1 text-sm text-muted-foreground">
            <ShieldQuestion className="mt-0.5 size-4 shrink-0 text-primary-text" aria-hidden />
            Only assess systems you own or have written permission to test.
          </p>
        </div>
      </Reveal>
    </div>
  );
}

function Explainer({
  icon: Icon,
  title,
  items,
  tone,
}: {
  icon: typeof Radar;
  title: string;
  items: string[];
  tone?: "primary";
}) {
  return (
    <Inset className={cn("rounded-[20px] p-5", tone === "primary" && "border-primary/30")}>
      <h2 className="flex items-center gap-2 text-base">
        <Icon className="size-[18px] text-primary-text" aria-hidden />
        {title}
      </h2>
      <ul className="mt-3 space-y-2 text-sm text-muted-foreground">
        {items.map((i) => (
          <li key={i} className="flex gap-2.5">
            <span aria-hidden className="mt-2 size-1.5 shrink-0 rounded-full bg-primary-text/70" />
            <span>{i}</span>
          </li>
        ))}
      </ul>
    </Inset>
  );
}
