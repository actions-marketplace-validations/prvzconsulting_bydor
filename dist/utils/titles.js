"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.problemTitle = void 0;
/**
 * Some titles start with how many were seen on that page ("213 uncaught/console error(s) at ..."). The count differs from page
 * to page while the problem is the same, so it is left out when findings are compared.
 */
const problemTitle = (title) => title.replace(/^\d+ (?!more )(.)/, (_, first) => first.toUpperCase());
exports.problemTitle = problemTitle;
