/** Save a Blob to disk using a temporary anchor. Browser only. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoke after the click has been processed.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Save text (PEM, JSON, CSV, armored package) as a file. */
export function saveText(text: string, filename: string, mime = "text/plain;charset=utf-8"): void {
  saveBlob(new Blob([text], { type: mime }), filename);
}

/** Decode base64 into a Blob so binary values (ciphertext, signatures) can be saved. */
export function base64ToBlob(b64: string, mime = "application/octet-stream"): Blob {
  const binary = atob(b64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new Blob([bytes], { type: mime });
}
