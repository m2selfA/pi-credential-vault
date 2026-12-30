/** All layout and disclosure choices belong to the local user, not tool arguments. */
export const LAYOUTS = ["A", "B", "C", "D", "E", "F", "G", "H"] as const;
export const MASKS = ["M1", "M2", "M3"] as const;
export const SUBMITS = ["S1", "S2", "S3"] as const;
export type Layout = typeof LAYOUTS[number];
export interface DialogPreferences {
	readonly single: Layout;
	readonly multiple: Layout;
	readonly mask: typeof MASKS[number];
	readonly submit: typeof SUBMITS[number];
}
export const DEFAULT_DIALOG: DialogPreferences = Object.freeze({
	single: "B", multiple: "E", mask: "M1", submit: "S2",
});

export function dialogPreferences(raw: unknown): DialogPreferences {
	const obj = raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
	return {
		single: LAYOUTS.find(x => x === obj.single) ?? DEFAULT_DIALOG.single,
		multiple: LAYOUTS.find(x => x === obj.multiple) ?? DEFAULT_DIALOG.multiple,
		mask: MASKS.find(x => x === obj.mask) ?? DEFAULT_DIALOG.mask,
		submit: SUBMITS.find(x => x === obj.submit) ?? DEFAULT_DIALOG.submit,
	};
}
