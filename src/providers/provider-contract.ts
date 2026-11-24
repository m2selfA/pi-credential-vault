/**
 * Process-local provider ownership protocol shared with provider extensions.
 *
 * The vault consumes this contract before it wraps native providers. The registry uses Symbol.for
 * so separately installed package copies can exchange the same contract.
 */
const PROVIDER_CONTRACTS_KEY = Symbol.for("pi.provider-contracts.v1");
export const PROVIDER_CONTRACT_MARKER = Symbol.for("pi.provider-contract.marker.v1");

export type ProviderContract = Readonly<{
	version: 1;
	providerId: string;
	owner: string;
	transport: "exclusive";
	credentialResolution: "native" | "composable";
}>;

type ProviderContractRegistry = {
	version: 1;
	contracts: Map<string, ProviderContract>;
};

type ContractMarkedProvider = {
	[PROVIDER_CONTRACT_MARKER]?: ProviderContract;
};

function getRegistry(create: boolean): ProviderContractRegistry | undefined {
	const existing = Reflect.get(globalThis as object, PROVIDER_CONTRACTS_KEY) as
		| ProviderContractRegistry
		| undefined;
	if (existing?.version === 1 && existing.contracts instanceof Map) {
		return existing;
	}
	if (!create) return undefined;

	const registry: ProviderContractRegistry = {
		version: 1,
		contracts: new Map(),
	};
	Reflect.set(globalThis as object, PROVIDER_CONTRACTS_KEY, registry);
	return registry;
}

export function announceProviderContract(contract: ProviderContract): void {
	const registry = getRegistry(true)!;
	const existing = registry.contracts.get(contract.providerId);
	if (existing && existing.owner !== contract.owner) {
		throw new Error(
			`Provider contract conflict for ${contract.providerId}: ${existing.owner} already owns the provider`,
		);
	}
	registry.contracts.set(contract.providerId, contract);
}

export function retractProviderContract(providerId: string, owner: string): void {
	const registry = getRegistry(false);
	const existing = registry?.contracts.get(providerId);
	if (registry && existing?.owner === owner) {
		registry.contracts.delete(providerId);
	}
}

export function markProviderWithContract<T extends object>(
	provider: T,
	contract: ProviderContract,
): T {
	Object.defineProperty(provider, PROVIDER_CONTRACT_MARKER, {
		configurable: false,
		enumerable: false,
		value: contract,
		writable: false,
	});
	return provider;
}

export function getAnnouncedProviderContract(
	providerId: string,
): ProviderContract | undefined {
	return getRegistry(false)?.contracts.get(providerId);
}

export function readProviderContract(
	provider: unknown,
): ProviderContract | undefined {
	if (!provider || typeof provider !== "object") return undefined;
	return (provider as ContractMarkedProvider)[PROVIDER_CONTRACT_MARKER];
}

export function isExclusiveProvider(
	providerId: string,
	provider?: unknown,
): boolean {
	const marked = readProviderContract(provider);
	if (marked) {
		return marked.providerId === providerId && marked.transport === "exclusive";
	}
	return getAnnouncedProviderContract(providerId)?.transport === "exclusive";
}
