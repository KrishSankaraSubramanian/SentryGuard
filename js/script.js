async function analyze() {

    let text = document.getElementById("input").value;
    let output = document.getElementById("output");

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

        output.innerHTML =
            `
            <h2>${data.risk_level}</h2>
            <p><strong>Category:</strong> ${data.category}</p>
            <p><strong>Risk Score:</strong> ${data.risk_score}/100</p>
            <p><strong>Reasons:</strong></p>
            <ul>
                ${data.reasons.map(reason => `<li>${reason}</li>`).join("")}
            </ul>
            <p>${data.recommendation}</p>
            `;

    } catch (error) {

        output.innerHTML =
            "<p>Unable to connect to the backend server.</p>";

        console.error(error);
    }
}

async function submitReport() {

    let scamType =
        document.getElementById("scam-type").value;

    let description =
        document.getElementById("description").value;

    let result =
        document.getElementById("report-result");

    result.innerHTML =
        `
        <h3>Report Submitted</h3>
        <p><strong>Type:</strong> ${scamType}</p>
        <p>Thank you for helping improve Sentry Guard.</p>
        `;

    console.log({
        scamType,
        description
    });
}