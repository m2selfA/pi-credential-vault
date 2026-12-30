import { describe, expect, it } from "vitest";
import { normalizeConfig } from "../config/controller.js";
import { DEFAULT_CONFIG } from "../config/defaults.js";

const defaults = { single: "B", multiple: "E", mask: "M1", submit: "S2" };

describe("masked dialog preferences", () => {
	it("uses B/E, M1 and S2 for new and existing installations", () => {
		expect(DEFAULT_CONFIG.secretDialog).toEqual(defaults);
		for (const input of [undefined, {}, { backend: "age" }, { secretDialog: null }]) {
			expect(normalizeConfig(input).secretDialog).toEqual(defaults);
		}
	});
	it("roundtrips every layout and falls back per field, without interpreting extra properties", () => {
		for (const single of "ABCDEFGH") {
			const secretDialog = { single, multiple: single, mask: "M3", submit: "S3" };
			const saved = normalizeConfig({ secretDialog });
			expect(normalizeConfig(JSON.parse(JSON.stringify(saved))).secretDialog).toEqual(secretDialog);
		}
		expect(normalizeConfig({secretDialog: { single: "\x1b", multiple: "D", mask: ["M2"], submit: "S1", show: true }}).secretDialog)
			.toEqual({ ...defaults, multiple: "D", submit: "S1" });
	});
});
