// Late tool results may arrive even after expiry. These sensitive patterns
// stay in the JS heap until process exit. This registry is not an auth store.
export function literalOnly(value: string): boolean {
	return Array.from(value).length < 8;
}

function variants(value: string): Set<string> {
	const forms = new Set([value]);
	if (literalOnly(value)) return forms;
	const bytes = Buffer.from(value, "utf8");
	const hex = bytes.toString("hex");
	const uri = encodeURIComponent(bytes.toString("utf8"));
	forms.add(JSON.stringify(value).slice(1, -1));
	forms.add(uri);
	forms.add(uri.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase()));
	forms.add(uri.replaceAll("%20", "+"));
	forms.add(hex);
	forms.add(hex.toUpperCase());
	for (const encoding of ["base64", "base64url"] as const) {
		forms.add(bytes.toString(encoding));
		forms.add(bytes.toString(encoding).replace(/=+$/, ""));
		// Only complete sextets entirely inside the credential are independent
		// of the unknown username and suffix bytes on either side.
		for (let offset = 0; offset < 3; offset++) {
			const padded = Buffer.concat([Buffer.alloc(offset), bytes]);
			forms.add(padded.toString(encoding).slice(Math.ceil(offset * 8 / 6), Math.floor(padded.length * 8 / 6)));
		}
	}
	return forms;
}

export class RedactionRegistry {
	readonly #forms = new Map<string, { marker: string; since: number }>();
	readonly #compiled = new Map<number, RegExp>();
	#version = 0;
	get generation(): number { return this.#version; }

	register(value: string, id?: string): void {
		if (!value) return;
		let changed = false;
		const marker = id && /^[\w.:@-]{1,128}$/.test(id) ? `[REDACTED:${id}]` : "[REDACTED]";
		for (const form of variants(value)) {
			if (!form || this.#forms.has(form)) continue;
			this.#forms.set(form, { marker, since: this.#version + 1 });
			changed = true;
		}
		if (changed) this.#version++;
	}

	text(input: string, generation = this.#version): string {
		if (!input || !generation) return input;
		try {
			let regex = this.#compiled.get(generation);
			if (!regex) {
				const alternatives = [...this.#forms.keys()]
					.filter(key => this.#forms.get(key)!.since <= generation)
					.sort((a, b) => b.length - a.length)
					.map(literal => literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
				if (!alternatives.length) return input;
				regex = new RegExp(alternatives.join("|"), "g");
				if (this.#compiled.size >= 8) this.#compiled.delete(this.#compiled.keys().next().value!);
				this.#compiled.set(generation, regex);
			}
			return input.replace(regex, match => this.#forms.get(match)!.marker);
		} catch {
			// SyntaxError from a RegExp can include the full source.
			throw new Error("Vault could not safely redact this result.");
		}
	}
}

const KEY = Symbol.for("pi-credential-vault.redaction.v1");
const host = globalThis as typeof globalThis & { [KEY]?: RedactionRegistry };
export const redactions = host[KEY] ??= new RedactionRegistry();
