import { useState } from "react";
import { ShieldCheck, X } from "lucide-react";
import type { SNMPConfig } from "../types/topology";

/** Props for the optional SNMPv2c/v3 credentials modal dialog. */
interface SnmpModalProps {
  open: boolean;
  config: SNMPConfig;
  onClose: () => void;
  onSave: (cfg: SNMPConfig) => void;
}

/** Modal dialog for configuring optional read-only SNMPv2c or SNMPv3 discovery credentials. */
export function SnmpModal({ open, config, onClose, onSave }: SnmpModalProps) {
  const [draft, setDraft] = useState<SNMPConfig>(config);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-4 backdrop-blur-[1px]">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-100 px-5 py-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-slate-700" />
            <h2 className="text-sm font-semibold text-slate-900">Configuración SNMP (Opcional)</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 px-5 py-4 text-xs">
          <label className="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5">
            <div>
              <p className="font-medium text-slate-800">Habilitar descubrimiento profundo L2</p>
              <p className="text-[11px] text-slate-500">Consulta IF-MIB, LLDP, CDP y tablas MAC en puerto 161</p>
            </div>
            <input
              type="checkbox"
              checked={draft.enabled}
              onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
              className="h-4 w-4 rounded border-slate-300 text-slate-900"
            />
          </label>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block font-medium text-slate-700">Versión</label>
              <select
                value={draft.version}
                onChange={(e) => setDraft({ ...draft, version: e.target.value as "2c" | "3" })}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800 focus:border-slate-400 focus:outline-none"
              >
                <option value="2c">SNMPv2c</option>
                <option value="3">SNMPv3</option>
              </select>
            </div>

            <div>
              <label className="mb-1 block font-medium text-slate-700">Puerto UDP</label>
              <input
                type="number"
                value={draft.port}
                onChange={(e) => setDraft({ ...draft, port: Number(e.target.value) || 161 })}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-slate-800 focus:border-slate-400 focus:outline-none"
              />
            </div>
          </div>

          {draft.version === "2c" ? (
            <div>
              <label className="mb-1 block font-medium text-slate-700">Comunidad (solo lectura)</label>
              <input
                type="text"
                value={draft.community ?? ""}
                onChange={(e) => setDraft({ ...draft, community: e.target.value })}
                placeholder="public"
                className="w-full rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-mono text-slate-800 focus:border-slate-400 focus:outline-none"
              />
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block font-medium text-slate-700">Usuario</label>
                  <input
                    type="text"
                    value={draft.username ?? ""}
                    onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                    placeholder="netmap-ro"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800 focus:border-slate-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-medium text-slate-700">Nivel de seguridad</label>
                  <select
                    value={draft.sec_level ?? "authPriv"}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        sec_level: e.target.value as "noAuthNoPriv" | "authNoPriv" | "authPriv",
                      })
                    }
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800 focus:border-slate-400 focus:outline-none"
                  >
                    <option value="noAuthNoPriv">noAuthNoPriv</option>
                    <option value="authNoPriv">authNoPriv</option>
                    <option value="authPriv">authPriv</option>
                  </select>
                </div>
              </div>

              {(draft.sec_level ?? "authPriv") !== "noAuthNoPriv" && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block font-medium text-slate-700">Auth Protocol</label>
                    <select
                      value={draft.auth_protocol ?? "SHA"}
                      onChange={(e) =>
                        setDraft({ ...draft, auth_protocol: e.target.value as "MD5" | "SHA" | "SHA256" })
                      }
                      className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800"
                    >
                      <option value="MD5">MD5</option>
                      <option value="SHA">SHA</option>
                      <option value="SHA256">SHA256</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block font-medium text-slate-700">Auth Passphrase</label>
                    <input
                      type="password"
                      value={draft.auth_passphrase ?? ""}
                      onChange={(e) => setDraft({ ...draft, auth_passphrase: e.target.value })}
                      className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800"
                    />
                  </div>
                </div>
              )}

              {(draft.sec_level ?? "authPriv") === "authPriv" && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block font-medium text-slate-700">Priv Protocol</label>
                    <select
                      value={draft.priv_protocol ?? "AES"}
                      onChange={(e) =>
                        setDraft({ ...draft, priv_protocol: e.target.value as "DES" | "AES" | "AES256" })
                      }
                      className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800"
                    >
                      <option value="DES">DES</option>
                      <option value="AES">AES</option>
                      <option value="AES256">AES256</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block font-medium text-slate-700">Priv Passphrase</label>
                    <input
                      type="password"
                      value={draft.priv_passphrase ?? ""}
                      onChange={(e) => setDraft({ ...draft, priv_passphrase: e.target.value })}
                      className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-800"
                    />
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-slate-100 px-5 py-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50"
          >
            Cancelar
          </button>
          <button
            type="button"
            onClick={() => {
              onSave(draft);
              onClose();
            }}
            className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            Guardar credenciales
          </button>
        </div>
      </div>
    </div>
  );
}
