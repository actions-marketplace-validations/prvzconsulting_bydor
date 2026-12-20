"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.forced = void 0;
/** The module was asked for by name (--compliance pci), so it runs even where the page shows no sign of it. */
const forced = (ctx, module) => !!ctx.compliance && !ctx.compliance.auto && ctx.compliance.modules.includes(module);
exports.forced = forced;
