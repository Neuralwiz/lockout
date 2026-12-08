import type { JsonValue } from "./types.js";

/**
 * Canonical JSON for the protocol's JSON data model.
 * Keys use ECMAScript UTF-16 lexical ordering and numbers use JSON.stringify's
 * ECMAScript number serialization. Unsupported JS values are rejected.
 * This intentionally accepts JSON data only; callers must not pass class instances.
 */
export function canonicalize(value: JsonValue): string {
  const ancestors = new Set<object>();

  const visit = (input: unknown): string => {
    if (input === null) return "null";
    if (typeof input === "string" || typeof input === "boolean") {
      return JSON.stringify(input);
    }
    if (typeof input === "number") {
      if (!Number.isFinite(input)) throw new TypeError("Canonical JSON rejects non-finite numbers");
      return JSON.stringify(input);
    }
    if (typeof input !== "object") {
      throw new TypeError("Canonical JSON accepts JSON values only");
    }
    if (ancestors.has(input)) throw new TypeError("Canonical JSON rejects circular structures");
    ancestors.add(input);
    try {
      if (Array.isArray(input)) {
        const parts: string[] = [];
        for (let i = 0; i < input.length; i += 1) {
          if (!(i in input)) throw new TypeError("Canonical JSON rejects sparse arrays");
          parts.push(visit(input[i]));
        }
        return `[${parts.join(",")}]`;
      }

      const prototype = Object.getPrototypeOf(input);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError("Canonical JSON accepts plain objects only");
      }
      if (Object.getOwnPropertySymbols(input).length > 0) {
        throw new TypeError("Canonical JSON rejects symbol properties");
      }
      const descriptors = Object.getOwnPropertyDescriptors(input);
      const keys = Object.keys(descriptors).sort();
      const parts = keys.map((key) => {
        const descriptor = descriptors[key];
        if (!descriptor || !("value" in descriptor) || descriptor.enumerable !== true) {
          throw new TypeError("Canonical JSON rejects accessors and hidden properties");
        }
        return `${JSON.stringify(key)}:${visit(descriptor.value)}`;
      });
      return `{${parts.join(",")}}`;
    } finally {
      ancestors.delete(input);
    }
  };

  return visit(value);
}
