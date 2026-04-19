(() => {
    const liveTime = document.getElementById("liveTime");
    const notes = document.getElementById("assistantNotes");
    const reminderInput = document.getElementById("reminderInput");
    const reminderList = document.getElementById("reminderList");
    const addReminder = document.getElementById("addReminder");
    const commandOutput = document.getElementById("commandOutput");
    const commandButtons = document.querySelectorAll(".cmd-btn");

    if (liveTime) {
        const tick = () => {
            liveTime.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        };
        tick();
        setInterval(tick, 1000);
    }

    if (notes) {
        const saved = localStorage.getItem("vina_dummy_notes");
        if (saved) {
            notes.value = saved;
        }
        notes.addEventListener("input", () => {
            localStorage.setItem("vina_dummy_notes", notes.value);
        });
    }

    if (addReminder && reminderInput && reminderList) {
        addReminder.addEventListener("click", () => {
            const text = reminderInput.value.trim();
            if (!text) {
                return;
            }
            const li = document.createElement("li");
            li.textContent = text;
            reminderList.prepend(li);
            reminderInput.value = "";
        });
    }

    const responses = {
        summarize: "Dummy response: I can summarize your meeting notes into short action points.",
        schedule: "Dummy response: I can build your day plan by priority and available time blocks.",
        mail: "Dummy response: I can draft a professional email based on your bullet points.",
        research: "Dummy response: I can prepare a simple research brief with key findings."
    };

    commandButtons.forEach((button) => {
        button.addEventListener("click", () => {
            const key = button.dataset.command;
            if (commandOutput) {
                commandOutput.textContent = responses[key] || "Dummy response: Feature coming soon.";
            }
        });
    });
})();
