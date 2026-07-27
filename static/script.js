// script.js
// Frontend logic for the Password Strength Analyzer
// Handles all the AJAX calls and DOM updates

document.addEventListener("DOMContentLoaded", () => {

  // grab all the elements we'll need
  const pwdField     = document.getElementById("pwdField");
  const toggleVis    = document.getElementById("toggleVis");
  const scoreNum     = document.getElementById("scoreNum");
  const ratingLabel  = document.getElementById("ratingLabel");
  const barFill      = document.getElementById("barFill");
  const entropyVal   = document.getElementById("entropyVal");
  const crackVal     = document.getElementById("crackVal");
  const leakVal      = document.getElementById("leakVal");
  const tipsList     = document.getElementById("tipsList");
  const dbLog        = document.getElementById("dbLog");
  const saveMsg      = document.getElementById("saveMsg");
  const usernameField = document.getElementById("usernameField");
  const suggestCard  = document.getElementById("suggestCard");
  const suggestionList = document.getElementById("suggestionList");

  const chkLen = document.getElementById("chkLen");
  const chkLow = document.getElementById("chkLow");
  const chkUp  = document.getElementById("chkUp");
  const chkDig = document.getElementById("chkDig");
  const chkSym = document.getElementById("chkSym");

  // ---------- helpers ----------

  function setCheck(el, passed, label) {
    el.querySelector(".chk-icon").textContent = passed ? "✓" : "✗";
    el.className = "chk " + (passed ? "pass" : "fail");
  }

  function barColor(score) {
    if (score >= 80) return "#10b981";
    if (score >= 60) return "#3b82f6";
    if (score >= 40) return "#f59e0b";
    return "#ef4444";
  }

  function ratingClass(rating) {
    const map = {
      "Very Strong": "success",
      "Strong":      "info",
      "Moderate":    "warning",
      "Weak":        "danger",
      "Very Weak":   "danger",
    };
    return map[rating] || "";
  }

  // ---------- password show/hide ----------

  toggleVis.addEventListener("click", () => {
    if (pwdField.type === "password") {
      pwdField.type = "text";
      toggleVis.textContent = "🙈";
    } else {
      pwdField.type = "password";
      toggleVis.textContent = "👁";
    }
  });

  // ---------- analyze ----------

  async function runAnalyze() {
    const pwd = pwdField.value;
    if (!pwd) return;

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: pwd }),
      });
      const d = await res.json();
      if (d.error) return;

      // score bar
      scoreNum.textContent = d.score;
      barFill.style.width = d.score + "%";
      barFill.style.backgroundColor = barColor(d.score);

      ratingLabel.textContent = d.rating;
      ratingLabel.className = "badge " + ratingClass(d.rating);

      // stats
      entropyVal.textContent = d.entropy + " bits";
      crackVal.textContent   = d.crack_time;
      leakVal.textContent    = d.is_leaked ? "⚠ Found in leaks" : "✓ Not found";
      leakVal.style.color    = d.is_leaked ? "#ef4444" : "#10b981";

      // checklist
      setCheck(chkLen, d.complexity.length_ok);
      setCheck(chkLow, d.complexity.lowercase);
      setCheck(chkUp,  d.complexity.uppercase);
      setCheck(chkDig, d.complexity.digits);
      setCheck(chkSym, d.complexity.symbols);

      // tips
      tipsList.innerHTML = "";
      d.tips.forEach(t => {
        const li = document.createElement("li");
        li.textContent = t;
        tipsList.appendChild(li);
      });

      // reset save message when user types a new password
      saveMsg.className = "save-msg hidden";

    } catch (err) {
      console.error("analyze error:", err);
    }
  }

  document.getElementById("btnAnalyze").addEventListener("click", runAnalyze);
  pwdField.addEventListener("input", () => {
    saveMsg.className = "save-msg hidden";
    runAnalyze();
  });

  // ---------- suggest ----------

  document.getElementById("btnSuggest").addEventListener("click", async () => {
    const pwd = pwdField.value;

    const res = await fetch("/api/suggest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pwd }),
    });
    const d = await res.json();

    suggestionList.innerHTML = "";
    d.suggestions.forEach(item => {
      const li = document.createElement("li");

      const info = document.createElement("div");
      info.className = "sug-info";
      info.innerHTML = `<strong>${escapeHtml(item.password)}</strong><small>${item.type} &bull; ${item.entropy} bits</small>`;

      const btns = document.createElement("div");
      btns.className = "sug-btns";

      const useBtn = document.createElement("button");
      useBtn.className = "btn-use";
      useBtn.textContent = "Use";
      useBtn.addEventListener("click", () => {
        pwdField.value = item.password;
        runAnalyze();
      });

      const saveUseBtn = document.createElement("button");
      saveUseBtn.className = "btn-save-use";
      saveUseBtn.textContent = "Save & Use 💾";
      saveUseBtn.addEventListener("click", () => {
        pwdField.value = item.password;
        runAnalyze();
        doSave(item.password);
      });

      btns.appendChild(useBtn);
      btns.appendChild(saveUseBtn);
      li.appendChild(info);
      li.appendChild(btns);
      suggestionList.appendChild(li);
    });

    suggestCard.style.display = "block";
  });

  // ---------- save to db ----------

  async function doSave(passwordOverride) {
    const pwd      = passwordOverride || pwdField.value;
    const username = usernameField.value.trim() || "supradip";

    if (!pwd) {
      saveMsg.textContent = "Enter a password first.";
      saveMsg.className = "save-msg err";
      return;
    }

    saveMsg.textContent = `Saving for '${username}'...`;
    saveMsg.className = "save-msg";

    try {
      const res = await fetch("/api/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password: pwd }),
      });
      const d = await res.json();

      if (d.success) {
        saveMsg.textContent = `✓ Saved! (${username} now has ${d.history_count} password(s) in history)`;
        saveMsg.className = "save-msg ok";
        dbLog.textContent = `[OK] ${d.message}\nHistory records for '${username}': ${d.history_count}`;
      } else {
        saveMsg.textContent = `✗ Rejected: ${d.message}`;
        saveMsg.className = "save-msg err";
        dbLog.textContent = `[BLOCKED] ${d.message}`;
      }
    } catch (err) {
      saveMsg.textContent = "Network error while saving.";
      saveMsg.className = "save-msg err";
    }
  }

  document.getElementById("btnSave").addEventListener("click", () => doSave());

  // ---------- util ----------

  function escapeHtml(str) {
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  // kick off initial analysis with default value
  runAnalyze();
});
