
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

        // Clear old results
        output.replaceChildren();

        // Risk Level
        let heading = document.createElement("h2");
        heading.textContent = data.risk_level || "Analysis Complete";
        output.appendChild(heading);

        // Category
        let category = document.createElement("p");
        category.textContent = "Category: " + (data.category || "Unknown");
        output.appendChild(category);

        // Risk Score
        let score = document.createElement("p");
        score.textContent = "Risk Score: " + data.risk_score + "/100";
        output.appendChild(score);

        // Detected Keywords
        let keywordHeading = document.createElement("h3");
        keywordHeading.textContent = "Detected Keywords";
        output.appendChild(keywordHeading);

        let keywordList = document.createElement("ul");

        (data.detected_keywords || []).forEach(function(keyword) {

            let item = document.createElement("li");
            item.textContent = keyword;
            keywordList.appendChild(item);

        });

        if (keywordList.children.length === 0) {

            let item = document.createElement("li");
            item.textContent = "No known keywords detected";
            keywordList.appendChild(item);

        }

        output.appendChild(keywordList);

        // Detection Reasons
        let reasonsHeading = document.createElement("h3");
        reasonsHeading.textContent = "Detection Reasons";
        output.appendChild(reasonsHeading);

        let reasonsList = document.createElement("ul");

        (data.reasons || []).forEach(function(reason) {

            let item = document.createElement("li");
            item.textContent = reason;
            reasonsList.appendChild(item);

        });

        output.appendChild(reasonsList);

        // ==============================
        // URL Analysis Results
        // ==============================

        let urlHeading = document.createElement("h3");
        urlHeading.textContent = "URL Analysis";
        output.appendChild(urlHeading);

        let urlResults = data.url_results || [];

        if (urlResults.length === 0) {

            let noLinks = document.createElement("p");
            noLinks.textContent = "No URLs were found in this message.";
            output.appendChild(noLinks);

        } else {

            urlResults.forEach(function(urlInfo) {

                let urlBox = document.createElement("div");

                // Display the URL as text, not as a clickable link
                let linkText = document.createElement("p");
                linkText.textContent = "Link found: " + urlInfo.url;
                output.appendChild(linkText);

                // URL score
                let urlScore = document.createElement("p");
                urlScore.textContent =
                    "URL Indicator Score: " + urlInfo.risk_score;
                urlBox.appendChild(urlScore);

                // URL findings
                if (urlInfo.findings && urlInfo.findings.length > 0) {

                    let findingsHeading = document.createElement("h4");
                    findingsHeading.textContent = "Warning Signs";
                    urlBox.appendChild(findingsHeading);

                    let findingsList = document.createElement("ul");

                    urlInfo.findings.forEach(function(finding) {

                        let item = document.createElement("li");
                        item.textContent = finding;
                        findingsList.appendChild(item);

                    });

                    urlBox.appendChild(findingsList);

                } else {

                    let noWarnings = document.createElement("p");
                    noWarnings.textContent =
                        "No structural warning signs detected.";
                    urlBox.appendChild(noWarnings);

                }

                output.appendChild(urlBox);

            });
        }

        // URL Score
        let totalURLScore = document.createElement("p");
        totalURLScore.textContent =
            "Total URL Points Added: " + (data.url_points || 0);
        output.appendChild(totalURLScore);

        // Recommendation
        let recommendation = document.createElement("p");
        recommendation.textContent =
            data.recommendation || "Use caution with unexpected messages.";
        output.appendChild(recommendation);

        // Disclaimer
        let disclaimer = document.createElement("p");
        disclaimer.textContent =
            "Automated results are estimates. A low score does not guarantee safety.";
        output.appendChild(disclaimer);

    } catch (error) {

        output.textContent =
            "Unable to connect to Sentry Guard. Please try again.";

        console.error("Analyze error:", error);
    }
}


// ==============================
// Submit Community Scam Report
// ==============================

async function submitReport() {

    let scamType = document.getElementById("scam-type").value.trim();
    let description = document.getElementById("description").value.trim();

    // Support either result div ID used in previous versions
    let result =
        document.getElementById("report-result") ||
        document.getElementById("report-output");

    if (!result) {
        console.error("Report result element was not found.");
        return;
    }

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

        result.textContent =
            data.message || "Report submitted successfully!";

        document.getElementById("scam-type").value = "";
        document.getElementById("description").value = "";

    } catch (error) {

        result.textContent =
            "Unable to submit your report. Please try again.";

        console.error("Report error:", error);
    }
}
