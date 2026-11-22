
async function analyze() {

    let text = document.getElementById("input").value.trim();
    let output = document.getElementById("output");

    if (text === "") {
        output.textContent = "Please enter a message to analyze.";
        return;
    }

    output.textContent = "Analyzing message...";

    try {

        let response = await fetch(
            "https://sentry-guard.onrender.com/api/analyze",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    message: text
                })
            }
        );

        let data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Analysis failed.");
        }

        output.innerHTML = "";

        let heading = document.createElement("h2");
        heading.textContent = data.risk_level || "Analysis Complete";
        output.appendChild(heading);

        let category = document.createElement("p");
        category.textContent = "Category: " + (data.category || "Unknown");
        output.appendChild(category);

        let score = document.createElement("p");
        score.textContent = "Risk Score: " + (data.risk_score ?? "N/A") + "/100";
        output.appendChild(score);

        let reasonsHeading = document.createElement("p");
        reasonsHeading.textContent = "Reasons:";
        output.appendChild(reasonsHeading);

        let list = document.createElement("ul");

        (data.reasons || []).forEach(function(reason) {
            let item = document.createElement("li");
            item.textContent = reason;
            list.appendChild(item);
        });

        output.appendChild(list);

        let recommendation = document.createElement("p");
        recommendation.textContent = data.recommendation || "Use caution with unexpected messages.";
        output.appendChild(recommendation);

    } catch (error) {

        output.textContent = "Unable to connect to Sentry Guard. Please try again.";

        console.error("Analyze error:", error);
    }
}


async function submitReport() {

    let scamType = document.getElementById("scam-type").value.trim();
    let description = document.getElementById("description").value.trim();
    let result = document.getElementById("report-result");

    if (scamType === "" || description === "") {
        result.textContent = "Please fill out both fields.";
        return;
    }

    result.textContent = "Submitting report...";

    try {

        let response = await fetch(
            "https://sentry-guard.onrender.com/api/report",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    scam_type: scamType,
                    description: description
                })
            }
        );

        let data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Report submission failed.");
        }

        result.textContent = "Report submitted successfully! Thank you for helping improve Sentry Guard.";

        document.getElementById("scam-type").value = "";
        document.getElementById("description").value = "";

    } catch (error) {

        result.textContent = "Unable to submit your report. Please try again.";

        console.error("Report error:", error);
    }
}
