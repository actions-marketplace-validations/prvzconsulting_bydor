/**
 * Some titles start with how many were seen on that page ("213 uncaught/console error(s) at ..."). The count differs from page
 * to page while the problem is the same, so it is left out when findings are compared.
 */
export const problemTitle = (title: string): string => title.replace(/^\d+ (?!more )(.)/, (_, first: string) => first.toUpperCase());
