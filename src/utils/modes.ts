import type { ComplianceModule, ScanContext } from '../types';

/** The module was asked for by name (--compliance pci), so it runs even where the page shows no sign of it. */
export const forced = (ctx: ScanContext, module: ComplianceModule): boolean =>
  !!ctx.compliance && !ctx.compliance.auto && ctx.compliance.modules.includes(module);

