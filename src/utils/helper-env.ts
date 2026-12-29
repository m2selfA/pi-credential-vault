// Internal helpers aren't user-approved shell commands. Do not pass them
// Pi's complete environment, including age identities and unrelated tokens.
const platform = /^(?:PATH|PATHEXT|SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|PROGRAMFILES|PROGRAMDATA|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|HOMEDRIVE|HOMEPATH|TMPDIR|TEMP|TMP|LANG|LC_ALL|LC_CTYPE|XDG_CONFIG_HOME|XDG_RUNTIME_DIR)$/i;
const cli = /^(?:OP_SESSION(?:_[A-Za-z0-9_]+)?|OP_CONFIG_DIR|OP_BIOMETRIC_UNLOCK_ENABLED|DBUS_SESSION_BUS_ADDRESS|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|SSL_CERT_FILE|SSL_CERT_DIR)$/i;
const alternateAccount = /^(?:OP_CONNECT_HOST|OP_CONNECT_TOKEN|OP_SERVICE_ACCOUNT_TOKEN)$/i;

export function helperEnvironment(kind: "local" | "op", source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
	const env: NodeJS.ProcessEnv = Object.create(null);
	for (const name of Object.keys(source)) {
		if (kind === "op" && alternateAccount.test(name) && source[name]) {
			// Never silently switch from a configured service to a signed-in account.
			throw new Error("Only signed-in account mode is supported.");
		}
		if (platform.test(name) || (kind === "op" && cli.test(name))) env[name] = source[name];
	}
	if (kind === "op") env.OP_CACHE = "false";
	return env;
}
