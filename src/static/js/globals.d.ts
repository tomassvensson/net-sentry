/* Types for the objects the scripts share through `window`, and for htmx.
 * Only used by `npm run typecheck`; the browser never loads this file. */

interface NetSentryRequests {
    /** Fetch and parse a JSON API response; the error message says what failed and when. */
    fetchJson(action: string, url: string, options?: RequestInit): Promise<any>;
    message(action: string, url: string, method: string, detail?: string, status?: number): string;
}

interface NetSentryTime {
    format(date: Date, style?: string): string;
    localiseText(text: string): string;
    /** The IANA time zone name. */
    zone(): string;
    compactAge(timestamp: number, now?: number): string;
    updateAges(root?: ParentNode): void;
}

interface NetSentryNetworks {
    read(root: ParentNode): {ssid: string; aps: string[]}[];
}

interface NetSentryDom {
    /** Create an element with an optional class and text (set as text, never parsed as HTML). */
    el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string | null, text?: string | null): HTMLElementTagNameMap[K];
}

interface NetSentryPortMode {
    /** Asks whether a port scan merges into or replaces the stored open ports; null when cancelled. */
    ask(subject: string, options?: {warning?: string; choose?: boolean}): Promise<'merge' | 'replace' | null>;
}

interface NetSentryCharts {
    /* The spec types are the @typedefs at the top of charts.js. */
    render(host: ChartHost, spec: ChartSeriesSpec): void;
    periods(host: ChartHost, spec: ChartPeriodsSpec): void;
    heatmap(host: ChartHost, spec: ChartHeatmapSpec): void;
    scatter(host: ChartHost, spec: ChartScatterSpec): void;
    curves(host: ChartHost, spec: ChartCurvesSpec): void;
    formats: Record<ChartFormat, (value: number) => string>;
    duration(seconds: number): string;
    number(value: number): string;
    when(time: string | number, long?: boolean): string;
}

interface NetSentryReport {
    /** Remember a failure for the problem report; addresses and query strings are removed. */
    record(text: string): void;
    /** A "Didn't find what you were looking for?" button that opens the report. */
    link(context: string): HTMLButtonElement;
}

interface Window {
    /** Absent on pages without report.js. */
    NetSentryReport?: NetSentryReport;
    NetSentryRequests: NetSentryRequests;
    NetSentryTime: NetSentryTime;
    NetSentryNetworks: NetSentryNetworks;
    NetSentryCharts: NetSentryCharts;
    NetSentryDom: NetSentryDom;
    NetSentryPortMode: NetSentryPortMode;
}

declare const NetSentryRequests: NetSentryRequests;
declare const NetSentryDom: NetSentryDom;
declare const htmx: {
    ajax(verb: string, path: string, context?: any): Promise<void>;
    trigger(element: Element | string, event: string, detail?: any): void;
    process(element: Element): void;
    [name: string]: any;
};
