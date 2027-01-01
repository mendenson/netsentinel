"use strict";

const form = document.getElementById("capture-form");
const fileInput = document.getElementById("capture-file");
const packetLimit = document.getElementById("packet-limit");
const analyzeButton = document.getElementById("analyze-button");
const results = document.getElementById("results");

const filterPanel = document.getElementById("traffic-filters");
const filterForm = document.getElementById("filter-form");
const applyButton = document.getElementById("apply-filters");
const clearButton = document.getElementById("clear-filters");
const clearInvestigationButton = document.getElementById(
    "clear-investigation"
);

const filterFields = {
    protocols: document.getElementById("filter-protocols"),
    source_ips: document.getElementById("filter-source-ips"),
    destination_ips: document.getElementById(
        "filter-destination-ips"
    ),
    destination_ports: document.getElementById(
        "filter-destination-ports"
    )
};

const chartIds = [
    "protocol-chart",
    "ports-chart",
    "source-chart",
    "destination-chart",
    "timeline-chart"
];

let investigationId = null;
let busy = false;


function setText(id, value) {
    document.getElementById(id).textContent = value;
}


function showStatus(message, type = "") {
    const status = document.getElementById("status");

    status.textContent = message;
    status.className = `status ${type}`;
}


function setBusy(value) {
    busy = value;

    [
        fileInput,
        packetLimit,
        analyzeButton,
        applyButton,
        clearButton,
        clearInvestigationButton,
        ...Object.values(filterFields)
    ].forEach(element => {
        element.disabled = value;
    });
}


function clearChart(id) {
    const element = document.getElementById(id);

    if (
        window.Plotly &&
        element.classList.contains("js-plotly-plot")
    ) {
        Plotly.purge(element);
    }

    element.textContent = "";
}


function resetResults() {
    investigationId = null;

    results.hidden = true;
    filterPanel.hidden = true;

    document.getElementById("packet-warning").hidden = true;

    setText("filter-summary", "");
    setText("capture-name", "");

    Object.values(filterFields).forEach(select => {
        select.replaceChildren();
    });

    chartIds.forEach(clearChart);
}


async function discardInvestigation() {
    const previousId = investigationId;

    resetResults();

    if (!previousId) {
        return true;
    }

    try {
        const response = await fetch("/api/investigation", {
            method: "DELETE",
            headers: {
                "X-NetSentinel-Investigation": previousId
            }
        });

        return response.ok;

    } catch {
        return false;
    }
}


function cleanupMessage(message, cleared) {
    if (cleared) {
        return message;
    }

    return (
        message +
        " Previous server-side data could not be removed " +
        "immediately and remains subject to expiration."
    );
}


function renderCaptureMetrics(capture) {
    setText("total-packets", capture.total_packets);
    setText("ip-packets", capture.ip_packets);
    setText("non-ip-packets", capture.non_ip_packets);

    document.getElementById("packet-warning").hidden =
        !capture.packet_limit_reached;
}


function renderOverviewMetrics(overview) {
    setText("captured-bytes", overview.captured_ip_bytes);
    setText("source-ips", overview.unique_source_ips);
    setText("destination-ips", overview.unique_destination_ips);
    setText("directional-flows", overview.directional_flows);
}


function renderFilterSummary(filtered, total) {
    setText(
        "filter-summary",
        `Showing ${filtered} of ${total} IP packets.`
    );
}


function populateFilterOptions(options) {
    for (const [field, select] of Object.entries(filterFields)) {
        select.replaceChildren();

        for (const value of options[field] || []) {
            const option = document.createElement("option");

            option.value = String(value);
            option.textContent = String(value);

            select.appendChild(option);
        }
    }
}


function readFilters() {
    const filters = {};

    for (const [field, select] of Object.entries(filterFields)) {
        const values = Array.from(
            select.selectedOptions,
            option => option.value
        );

        filters[field] = field === "destination_ports"
            ? values.map(Number)
            : values;
    }

    return filters;
}


function chartLayout() {
    return {
        height: 280,
        autosize: true,
        paper_bgcolor: "#0F1929",
        plot_bgcolor: "#0F1929",
        font: {
            color: "#E5EDF7"
        },
        margin: {
            l: 60,
            r: 20,
            t: 15,
            b: 55
        }
    };
}


function chartConfig() {
    return {
        responsive: true,
        displaylogo: false,
        modeBarButtonsToRemove: ["toImage"]
    };
}


function packetAxis(counts) {
    const maximum = Math.max(0, ...counts);

    return {
        type: "linear",
        title: {
            text: "Packets"
        },
        gridcolor: "#2D4058",
        rangemode: "tozero",
        tick0: 0,
        dtick: Math.max(1, Math.ceil(maximum / 5)),
        automargin: true
    };
}


async function renderBarChart(
    id,
    entries,
    color,
    horizontal = false
) {
    clearChart(id);

    const element = document.getElementById(id);

    if (entries.length === 0) {
        element.textContent = "No data available.";
        return;
    }

    const labels = entries.map(entry => entry[0]);
    const counts = entries.map(entry => entry[1]);

    const categoryAxis = {
        type: "category",
        gridcolor: "#2D4058",
        automargin: true
    };

    const trace = {
        type: "bar",
        orientation: horizontal ? "h" : "v",
        x: horizontal ? counts : labels,
        y: horizontal ? labels : counts,
        marker: {
            color
        }
    };

    const layout = chartLayout();

    if (horizontal) {
        layout.margin.l = 115;

        layout.xaxis = packetAxis(counts);
        layout.yaxis = {
            ...categoryAxis,
            autorange: "reversed"
        };
    } else {
        layout.xaxis = categoryAxis;
        layout.yaxis = packetAxis(counts);
    }

    await Plotly.newPlot(
        element,
        [trace],
        layout,
        chartConfig()
    );
}


async function renderTimeline(windows) {
    clearChart("timeline-chart");

    const element = document.getElementById("timeline-chart");

    if (windows.length === 0) {
        element.textContent = "No data available.";
        return;
    }

    const windowSeconds = 5;
    const starts = windows.map(window => window.window_start);
    const counts = windows.map(window => window.packet_count);

    const end = Math.max(...starts) + windowSeconds;

    const tickStep = Math.max(
        windowSeconds,
        Math.ceil(end / (windowSeconds * 8)) * windowSeconds
    );

    const trace = {
        type: "bar",
        x: starts.map(start => start + windowSeconds / 2),
        y: counts,
        width: windowSeconds,
        customdata: starts,
        marker: {
            color: "#38BDF8"
        },
        hovertemplate:
            "Window start: %{customdata} s" +
            "<br>Packets: %{y}<extra></extra>"
    };

    const layout = chartLayout();

    layout.xaxis = {
        type: "linear",
        title: {
            text: "Elapsed time (s)"
        },
        range: [0, end],
        tick0: 0,
        dtick: tickStep,
        gridcolor: "#2D4058",
        automargin: true
    };

    layout.yaxis = packetAxis(counts);

    await Plotly.newPlot(
        element,
        [trace],
        layout,
        chartConfig()
    );
}


async function renderCharts(overview) {
    const outcomes = await Promise.allSettled([
        renderBarChart(
            "protocol-chart",
            Object.entries(overview.protocol_distribution),
            "#38BDF8"
        ),
        renderBarChart(
            "ports-chart",
            overview.top_destination_ports,
            "#818CF8",
            true
        ),
        renderBarChart(
            "source-chart",
            overview.top_source_endpoints,
            "#38BDF8",
            true
        ),
        renderBarChart(
            "destination-chart",
            overview.top_destination_endpoints,
            "#14B8A6",
            true
        ),
        renderTimeline(overview.traffic_timeline)
    ]);

    if (outcomes.some(outcome => outcome.status === "rejected")) {
        throw new Error("Unable to render traffic charts.");
    }
}


async function invalidateInvestigation(clearFile = false) {
    if (busy) {
        return;
    }

    setBusy(true);

    try {
        const cleared = await discardInvestigation();

        if (clearFile) {
            fileInput.value = "";
        }

        showStatus(
            cleanupMessage(
                "Choose a capture file to begin an investigation.",
                cleared
            ),
            cleared ? "" : "warning"
        );

    } finally {
        setBusy(false);
    }
}


fileInput.addEventListener("change", () => {
    invalidateInvestigation();
});

packetLimit.addEventListener("input", () => {
    invalidateInvestigation();
});

clearInvestigationButton.addEventListener("click", () => {
    invalidateInvestigation(true);
});


form.addEventListener("submit", async event => {
    event.preventDefault();

    if (busy) {
        return;
    }

    const file = fileInput.files[0];
    const limit = Number(packetLimit.value);

    if (!file) {
        showStatus("Select a capture file.", "error");
        return;
    }

    if (!/\.(pcap|pcapng)$/i.test(file.name)) {
        showStatus("Unsupported capture file format.", "error");
        return;
    }

    if (file.size > Number(form.dataset.maxFileSize)) {
        showStatus("Capture file exceeds 50 MiB.", "error");
        return;
    }

    if (
        !Number.isInteger(limit) ||
        limit < 1 ||
        limit > Number(packetLimit.max)
    ) {
        showStatus("Invalid packet processing limit.", "error");
        return;
    }

    setBusy(true);

    let cleared = true;

    try {
        cleared = await discardInvestigation();

        showStatus("Processing capture...");

        const response = await fetch(
            `/api/capture?packet_limit=${limit}`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/octet-stream"
                },
                body: file
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to process capture."
            );
        }

        investigationId = data.investigation_id;

        renderCaptureMetrics(data.capture);
        renderOverviewMetrics(data.overview);

        populateFilterOptions(data.filter_options);

        renderFilterSummary(
            data.capture.ip_packets,
            data.capture.ip_packets
        );

        setText("capture-name", `Capture: ${file.name}`);

        results.hidden = false;
        filterPanel.hidden = false;

        await renderCharts(data.overview);

        showStatus(
            cleanupMessage(
                "Capture processing completed.",
                cleared
            ),
            cleared ? "success" : "warning"
        );

    } catch (error) {
        const removed = await discardInvestigation();

        showStatus(
            cleanupMessage(
                error.message || "Unable to process capture.",
                cleared && removed
            ),
            "error"
        );

    } finally {
        setBusy(false);
    }
});


async function applyFilters() {
    if (busy || !investigationId) {
        return;
    }

    const filters = readFilters();

    setBusy(true);

    let renderingStarted = false;

    try {
        showStatus("Applying traffic filters...");

        const response = await fetch("/api/overview", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-NetSentinel-Investigation": investigationId
            },
            body: JSON.stringify(filters)
        });

        if (response.status === 404) {
            resetResults();

            showStatus(
                "Investigation expired. Analyze the capture again.",
                "warning"
            );

            return;
        }

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to apply filters."
            );
        }

        renderingStarted = true;

        renderOverviewMetrics(data.overview);

        renderFilterSummary(
            data.filtered_ip_packets,
            data.total_ip_packets
        );

        await renderCharts(data.overview);

        showStatus("Traffic filters applied.", "success");

    } catch (error) {
        if (renderingStarted) {
            const cleared = await discardInvestigation();

            showStatus(
                cleanupMessage(
                    "Unable to update charts. Analyze the capture again.",
                    cleared
                ),
                "error"
            );
        } else {
            showStatus(
                "Unable to apply filters. " +
                "The previous results remain displayed.",
                "error"
            );
        }

    } finally {
        setBusy(false);
    }
}


filterForm.addEventListener("submit", event => {
    event.preventDefault();
    applyFilters();
});


clearButton.addEventListener("click", () => {
    if (busy || !investigationId) {
        return;
    }

    Object.values(filterFields).forEach(select => {
        Array.from(select.options).forEach(option => {
            option.selected = false;
        });
    });

    applyFilters();
});