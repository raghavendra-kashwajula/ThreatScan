"""
ThreatScan — Streamlit Dashboard
Run: streamlit run app.py
"""
import os, json, io
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from database   import ThreatScanDB
from heuristics import analyze

# ── Page config ──────────────────────────────────────────────
st.set_page_config(
    page_title="ThreatScan",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ───────────────────────────────────────────────
st.markdown("""
<style>
  [data-testid="stAppViewContainer"] { background:#080c16; }
  [data-testid="stSidebar"]          { background:#0d1220; border-right:1px solid rgba(0,212,255,.12); }
  .stButton>button { border:1px solid rgba(0,212,255,.3); background:transparent;
                     color:#00d4ff; font-family:monospace; }
  .stButton>button:hover { background:rgba(0,212,255,.08); border-color:#00d4ff; }
  .metric-card { background:#0d1220; border:1px solid rgba(0,212,255,.15);
                 border-radius:10px; padding:18px 20px; text-align:center; }
  .risk-high  { color:#ff4b5c; font-weight:700; }
  .risk-warn  { color:#ffaa00; font-weight:700; }
  .risk-safe  { color:#00e88a; font-weight:700; }
  .flag-chip  { display:inline-block; background:rgba(255,75,92,.12);
                border:1px solid rgba(255,75,92,.25); color:#ff4b5c;
                border-radius:4px; padding:2px 10px; font-size:12px; margin:2px; }
  .safe-chip  { display:inline-block; background:rgba(0,232,138,.1);
                border:1px solid rgba(0,232,138,.2); color:#00e88a;
                border-radius:4px; padding:2px 10px; font-size:12px; }
  h1,h2,h3   { font-family:'Syne',sans-serif !important; }
</style>
""", unsafe_allow_html=True)

# ── Init DB ───────────────────────────────────────────────────
@st.cache_resource
def get_db():
    return ThreatScanDB()

db = get_db()

# ── Helpers ───────────────────────────────────────────────────
COLOR = {"HIGH RISK": "#ff4b5c", "SUSPICIOUS": "#ffaa00", "LIKELY SAFE": "#00e88a"}
ICON  = {"HIGH RISK": "🔴", "SUSPICIOUS": "🟡", "LIKELY SAFE": "🟢"}

def verdict_color(v):
    return COLOR.get(v, "#aaa")

def get_api_key():
    return (st.session_state.get("api_key")
            or db.get_setting("api_key")
            or os.environ.get("ANTHROPIC_API_KEY", ""))

def call_ai(url, result):
    key = get_api_key()
    if not key:
        return "⚠️ No API key set. Go to Settings → enter your Anthropic API key."
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=key)
        flags_str = ", ".join(result["flags"]) if result["flags"] else "none"
        prompt = (
            f"URL: {url}\n"
            f"Risk Score: {result['score']}/100\n"
            f"Flags: {flags_str}\n\n"
            "Analyze this URL as a cybersecurity expert. State:\n"
            "THREAT TYPE, CONFIDENCE (HIGH/MEDIUM/LOW), KEY INDICATORS, RECOMMENDATION.\n"
            "3–4 sentences, plain text, no markdown."
        )
        msg = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=512,
            system=(
                "You are ThreatScan AI, a senior cybersecurity analyst. "
                "Analyze URLs for phishing, malware, spoofing and other threats. "
                "Be concise, professional, and direct. No markdown formatting."
            ),
            messages=[{"role": "user", "content": prompt}]
        )
        return msg.content[0].text
    except Exception as e:
        return f"AI analysis failed: {e}"

def gauge_figure(score, verdict):
    color = COLOR.get(verdict, "#aaa")
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={"font": {"color": color, "size": 48}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#5a6580"},
            "bar":  {"color": color, "thickness": 0.25},
            "bgcolor": "#0d1220",
            "steps": [
                {"range": [0,  25], "color": "rgba(0,232,138,0.08)"},
                {"range": [25, 60], "color": "rgba(255,170,0,0.08)"},
                {"range": [60,100], "color": "rgba(255,75,92,0.08)"},
            ],
            "threshold": {"line": {"color": color, "width": 3}, "value": score},
        },
        domain={"x": [0, 1], "y": [0, 1]},
    ))
    fig.update_layout(
        height=220, margin=dict(l=20, r=20, t=20, b=10),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#e8edf5"},
    )
    return fig

def checks_df(checks):
    rows = []
    for c in checks:
        status = "✅ Pass" if c["passed"] else ("⚠️ Warn" if c["warning"] else "❌ Fail")
        rows.append({"Check": c["name"], "Status": status,
                     "Value": c["value"], "Detail": c["detail"]})
    return pd.DataFrame(rows)

# ── Sidebar nav ───────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ **ThreatScan**")
    st.markdown("<small style='color:#5a6580'>AI-Powered URL Detection</small>",
                unsafe_allow_html=True)
    st.divider()
    page = st.radio("Navigate", [
        "🔍  URL Scanner",
        "📋  Bulk Scanner",
        "📁  Scan History",
        "📊  Analytics Dashboard",
        "🗄️  Database Viewer",
        "⚙️  Settings",
    ], label_visibility="collapsed")
    st.divider()
    stats = db.get_stats()
    st.metric("Total Scans",    stats["total"])
    st.metric("High Risk Found", stats["high_risk"],
              delta=f"{stats['high_risk']} flagged" if stats["high_risk"] else None,
              delta_color="inverse")

# ══════════════════════════════════════════════════════
# PAGE: URL SCANNER
# ══════════════════════════════════════════════════════
if "Scanner" in page:
    st.title("🔍 URL Scanner")
    st.caption("13-layer heuristic engine + Claude AI threat intelligence")

    with st.form("scan_form"):
        url_input    = st.text_input("Enter URL", placeholder="https://example.com",
                                     help="Paste any link — http, https, or bare domain")
        c1, c2, c3, c4 = st.columns(4)
        sensitivity  = c1.selectbox("Sensitivity", ["low", "medium", "high"], index=1)
        enable_ai    = c2.checkbox("AI Analysis", value=True)
        save_db      = c3.checkbox("Save to DB",  value=True)
        submitted    = st.form_submit_button("🔍 Scan URL", use_container_width=True)

    # Quick sample buttons
    st.markdown("**Quick samples:**")
    cols = st.columns(6)
    samples = [
        ("✅ GitHub",        "https://github.com"),
        ("🔴 IP Phishing",   "http://192.168.1.1/login?redirect=paypal.com"),
        ("🔴 Malware .exe",  "http://paypa1-secure.tk/verify.exe"),
        ("🟡 Shortener",     "https://bit.ly/3xAb12k"),
        ("🔴 Brand Spoof",   "http://login.paypal.com.verify.ru/signin"),
        ("🔴 Base64",        "http://apple-id-update.xyz/confirm?token=aHR0cHM6Ly9ldmlsLmNvbQ=="),
    ]
    for col, (label, surl) in zip(cols, samples):
        if col.button(label, use_container_width=True):
            st.session_state["prefill_url"] = surl
            st.rerun()

    if "prefill_url" in st.session_state:
        url_input = st.session_state.pop("prefill_url")
        submitted = True

    if submitted and url_input.strip():
        url = url_input.strip()
        with st.spinner("Running detection modules..."):
            prog = st.progress(0, text="Starting scan...")
            steps = ["Protocol Check","DNS Lookup","Heuristics","Keyword Match","Signature DB","Finalize"]
            import time
            for i, step in enumerate(steps):
                prog.progress((i+1)/len(steps), text=f"⚙️ {step}...")
                time.sleep(0.18)
            result = analyze(url, sensitivity)
        prog.empty()

        verdict = result["verdict"]
        score   = result["score"]
        color   = COLOR[verdict]

        # ── Result layout ──
        col_g, col_v, col_f = st.columns([1.2, 2, 2])

        with col_g:
            st.plotly_chart(gauge_figure(score, verdict),
                            use_container_width=True, config={"displayModeBar": False})

        with col_v:
            st.markdown(f"### {ICON[verdict]} {verdict}")
            st.markdown(f"**Risk Score:** <span style='color:{color};font-size:22px;font-weight:700'>{score}/100</span>",
                        unsafe_allow_html=True)
            st.markdown(f"**URL:** `{url}`")
            st.markdown(f"**Sensitivity:** {sensitivity.title()}")
            st.markdown(f"**Checks run:** {len(result['checks'])}")
            if score >= 60:
                st.error("⚠️ HIGH RISK — Do not visit this URL!")
            elif score >= 25:
                st.warning("⚠️ SUSPICIOUS — Proceed with caution")
            else:
                st.success("✅ LIKELY SAFE — No major threats detected")

        with col_f:
            st.markdown("**Threat Flags:**")
            if result["flags"]:
                for f in result["flags"]:
                    st.markdown(f"<span class='flag-chip'>⚑ {f}</span>",
                                unsafe_allow_html=True)
            else:
                st.markdown("<span class='safe-chip'>✓ No threats detected</span>",
                            unsafe_allow_html=True)

        st.divider()

        # ── URL Breakdown ──
        with st.expander("🔗 URL Breakdown", expanded=True):
            parts = result.get("parts", {})
            df_parts = pd.DataFrame(list(parts.items()), columns=["Component", "Value"])
            st.dataframe(df_parts, use_container_width=True, hide_index=True)

        # ── Detection Checks ──
        with st.expander(f"🛡️ Detection Checks ({len(result['checks'])})", expanded=True):
            st.dataframe(checks_df(result["checks"]),
                         use_container_width=True, hide_index=True)

        # ── AI Analysis ──
        if enable_ai:
            with st.expander("🤖 AI Threat Analysis (Claude)", expanded=True):
                with st.spinner("Analyzing with Claude AI..."):
                    ai_text = call_ai(url, result)
                st.info(ai_text)
        else:
            ai_text = ""

        # ── Save to DB ──
        if save_db:
            db.save_scan(url, score, verdict,
                         result["flags"], result["checks"],
                         ai_text, sensitivity)
            st.caption("✅ Saved to database")

        # ── Export ──
        report = {
            "url": url, "score": score, "verdict": verdict,
            "flags": result["flags"], "checks": result["checks"],
            "ai_analysis": ai_text, "sensitivity": sensitivity,
        }
        st.download_button("⬇️ Export JSON Report",
                           data=json.dumps(report, indent=2),
                           file_name="threatscan-report.json",
                           mime="application/json")

# ══════════════════════════════════════════════════════
# PAGE: BULK SCANNER
# ══════════════════════════════════════════════════════
elif "Bulk" in page:
    st.title("📋 Bulk URL Scanner")
    st.caption("Scan up to 50 URLs at once using heuristic analysis")

    demo_urls = "\n".join([
        "https://www.google.com",
        "https://github.com",
        "http://192.168.1.1/login?redirect=paypal.com",
        "http://paypa1-secure.tk/verify.exe",
        "https://bit.ly/3xAb12k",
        "http://login.paypal.com.verify.ru/signin",
        "https://stackoverflow.com",
    ])

    col_a, col_b = st.columns([3, 1])
    with col_a:
        bulk_text = st.text_area("Paste URLs (one per line)", height=180,
                                 placeholder="https://example.com\nhttp://suspicious.xyz/page\n...")
    with col_b:
        st.markdown("<br>", unsafe_allow_html=True)
        sensitivity_b = st.selectbox("Sensitivity", ["low","medium","high"], index=1, key="bulk_sens")
        save_session  = st.checkbox("Save session to DB", value=True)
        if st.button("📋 Load Demo URLs"):
            st.session_state["bulk_demo"] = demo_urls
            st.rerun()

    if "bulk_demo" in st.session_state:
        bulk_text = st.session_state.pop("bulk_demo")

    if st.button("▶️ Scan All URLs", use_container_width=True):
        lines = [l.strip() for l in (bulk_text or "").splitlines() if l.strip()][:50]
        if not lines:
            st.warning("Enter at least one URL")
        else:
            prog = st.progress(0)
            results_data = []
            placeholder = st.empty()
            import time
            for i, url in enumerate(lines):
                r = analyze(url, sensitivity_b)
                results_data.append({"URL": url, "Score": r["score"],
                                     "Verdict": r["verdict"],
                                     "Flags": len(r["flags"]),
                                     "flags": r["flags"]})
                prog.progress((i+1)/len(lines))
                time.sleep(0.04)
            prog.empty()

            # Summary metrics
            c1,c2,c3,c4 = st.columns(4)
            high = sum(1 for r in results_data if r["Score"]>=60)
            susp = sum(1 for r in results_data if 25<=r["Score"]<60)
            safe = sum(1 for r in results_data if r["Score"]<25)
            c1.metric("Total Scanned", len(results_data))
            c2.metric("🔴 High Risk",  high)
            c3.metric("🟡 Suspicious", susp)
            c4.metric("🟢 Safe",       safe)

            st.divider()

            # Results table
            df = pd.DataFrame([{
                "URL": r["URL"], "Score": r["Score"],
                "Verdict": r["Verdict"], "Flags": r["Flags"]
            } for r in results_data])
            st.dataframe(df, use_container_width=True, hide_index=True)

            # Save session
            if save_session:
                sid = db.save_bulk_session(
                    f"Bulk Scan {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M')}",
                    results_data
                )
                st.caption(f"✅ Session saved (ID: {sid})")

            # CSV export
            csv = df.to_csv(index=False)
            st.download_button("⬇️ Export CSV", data=csv,
                               file_name="bulk-scan-results.csv", mime="text/csv")

# ══════════════════════════════════════════════════════
# PAGE: SCAN HISTORY
# ══════════════════════════════════════════════════════
elif "History" in page:
    st.title("📁 Scan History")

    all_scans = db.get_all_scans()
    if not all_scans:
        st.info("No scan history yet. Run some scans first!")
        st.stop()

    df = pd.DataFrame(all_scans)
    df["scanned_at"] = pd.to_datetime(df["scanned_at"])

    # Filters
    with st.sidebar:
        st.markdown("**Filters**")
        verdict_filter = st.multiselect("Verdict",
            ["HIGH RISK","SUSPICIOUS","LIKELY SAFE"],
            default=["HIGH RISK","SUSPICIOUS","LIKELY SAFE"])
        score_range = st.slider("Risk Score", 0, 100, (0, 100))
        search_term = st.text_input("Search URL")

    filtered = df[
        df["verdict"].isin(verdict_filter) &
        df["score"].between(score_range[0], score_range[1])
    ]
    if search_term:
        filtered = filtered[filtered["url"].str.contains(search_term, case=False, na=False)]

    st.caption(f"Showing {len(filtered)} of {len(df)} scans")

    # Display table
    display_cols = ["id","url","score","verdict","scanned_at","source"]
    available = [c for c in display_cols if c in filtered.columns]
    st.dataframe(filtered[available].reset_index(drop=True),
                 use_container_width=True, hide_index=True)

    # Actions row
    col1, col2, col3 = st.columns(3)
    with col1:
        json_data = json.dumps([dict(r) for _, r in filtered.iterrows()], indent=2, default=str)
        st.download_button("⬇️ Export JSON", data=json_data,
                           file_name="history.json", mime="application/json")
    with col2:
        csv = filtered[available].to_csv(index=False)
        st.download_button("⬇️ Export CSV", data=csv,
                           file_name="history.csv", mime="text/csv")
    with col3:
        if st.button("🗑️ Clear History (keep demo)"):
            db.clear_all_scans()
            st.success("History cleared")
            st.rerun()

# ══════════════════════════════════════════════════════
# PAGE: ANALYTICS DASHBOARD
# ══════════════════════════════════════════════════════
elif "Analytics" in page:
    st.title("📊 Analytics Dashboard")

    stats = db.get_stats()
    all_scans = db.get_all_scans(limit=1000)

    # Metric cards
    c1,c2,c3,c4,c5 = st.columns(5)
    c1.metric("Total Scans",    stats["total"])
    c2.metric("High Risk",      stats["high_risk"],
              delta=f"{round(stats['high_risk']/max(stats['total'],1)*100)}%" if stats["total"] else None,
              delta_color="inverse")
    c3.metric("Suspicious",     stats["suspicious"])
    c4.metric("Safe",           stats["safe"])
    c5.metric("Avg Risk Score", stats["avg_score"])

    st.divider()

    if not all_scans:
        st.info("No data yet — scan some URLs to see analytics!")
        st.stop()

    df = pd.DataFrame(all_scans)
    df["scanned_at"] = pd.to_datetime(df["scanned_at"])

    col_l, col_r = st.columns(2)

    # Pie: verdict distribution
    with col_l:
        verdict_counts = df["verdict"].value_counts().reset_index()
        verdict_counts.columns = ["Verdict","Count"]
        fig_pie = px.pie(verdict_counts, names="Verdict", values="Count",
                         color="Verdict",
                         color_discrete_map=COLOR,
                         title="Risk Distribution",
                         hole=0.45)
        fig_pie.update_layout(paper_bgcolor="rgba(0,0,0,0)",
                              plot_bgcolor="rgba(0,0,0,0)",
                              font_color="#e8edf5")
        st.plotly_chart(fig_pie, use_container_width=True)

    # Bar: top threat flags
    with col_r:
        fc = stats["flag_counts"]
        if fc:
            top_flags = sorted(fc.items(), key=lambda x: x[1], reverse=True)[:8]
            fig_bar = px.bar(
                x=[t[1] for t in top_flags],
                y=[t[0] for t in top_flags],
                orientation="h",
                title="Top Threat Types",
                color_discrete_sequence=["#ff4b5c"],
            )
            fig_bar.update_layout(paper_bgcolor="rgba(0,0,0,0)",
                                  plot_bgcolor="rgba(0,0,0,0)",
                                  font_color="#e8edf5",
                                  xaxis_title="Count", yaxis_title="")
            st.plotly_chart(fig_bar, use_container_width=True)
        else:
            st.info("No flags data yet")

    # Line: scans over time
    df["date"] = df["scanned_at"].dt.date
    by_date = df.groupby("date").size().reset_index(name="Scans")
    fig_line = px.line(by_date, x="date", y="Scans",
                       title="Scans Over Time",
                       color_discrete_sequence=["#00d4ff"])
    fig_line.update_layout(paper_bgcolor="rgba(0,0,0,0)",
                           plot_bgcolor="rgba(0,0,0,0)",
                           font_color="#e8edf5")
    st.plotly_chart(fig_line, use_container_width=True)

    # Histogram: score distribution
    fig_hist = px.histogram(df, x="score", nbins=10, title="Risk Score Distribution",
                            color_discrete_sequence=["#7c3aed"])
    fig_hist.update_layout(paper_bgcolor="rgba(0,0,0,0)",
                           plot_bgcolor="rgba(0,0,0,0)",
                           font_color="#e8edf5")
    st.plotly_chart(fig_hist, use_container_width=True)

# ══════════════════════════════════════════════════════
# PAGE: DATABASE VIEWER
# ══════════════════════════════════════════════════════
elif "Database" in page:
    st.title("🗄️ Database Viewer")

    col_info1, col_info2, col_info3 = st.columns(3)
    col_info1.metric("DB Size", f"{db.get_db_size()} KB")
    col_info2.metric("Scans Table", db.count_scans())
    col_info3.metric("Bulk Sessions", len(db.get_bulk_sessions()))

    st.divider()

    # Table viewer
    st.subheader("Browse Tables")
    table = st.selectbox("Select table", ["scans", "bulk_sessions", "bulk_items", "settings"])
    rows, err = db.run_query(f"SELECT * FROM {table} LIMIT 100")
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        csv = pd.DataFrame(rows).to_csv(index=False)
        st.download_button(f"⬇️ Export {table}.csv", data=csv,
                           file_name=f"{table}.csv", mime="text/csv")
    elif err:
        st.error(err)
    else:
        st.info("Table is empty")

    st.divider()

    # Custom SQL
    st.subheader("Run Custom Query")
    sql = st.text_area("SQL (SELECT only)", height=80,
                       value="SELECT verdict, COUNT(*) as count FROM scans GROUP BY verdict",
                       placeholder="SELECT * FROM scans WHERE score > 60 LIMIT 20")
    if st.button("▶️ Run Query"):
        if sql.strip().upper().startswith("SELECT"):
            rows, err = db.run_query(sql)
            if err:
                st.error(err)
            elif rows:
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            else:
                st.info("Query returned no rows")
        else:
            st.warning("Only SELECT queries allowed")

# ══════════════════════════════════════════════════════
# PAGE: SETTINGS
# ══════════════════════════════════════════════════════
elif "Settings" in page:
    st.title("⚙️ Settings")

    with st.expander("🔑 API Configuration", expanded=True):
        api_key = st.text_input("Anthropic API Key",
                                value=db.get_setting("api_key",""),
                                type="password",
                                help="Get your key from console.anthropic.com")
        if st.button("💾 Save API Key"):
            db.save_setting("api_key", api_key)
            st.session_state["api_key"] = api_key
            st.success("API key saved!")
        if st.button("🧪 Test Connection"):
            if api_key:
                try:
                    import anthropic
                    c = anthropic.Anthropic(api_key=api_key)
                    c.messages.create(model="claude-sonnet-4-20250514", max_tokens=10,
                                      messages=[{"role":"user","content":"hi"}])
                    st.success("✅ API connection successful!")
                except Exception as e:
                    st.error(f"Connection failed: {e}")
            else:
                st.warning("Enter an API key first")

    with st.expander("🛡️ Scan Engine"):
        st.toggle("Deep Heuristics (all 13 checks)", value=True)
        st.toggle("Brand Spoof Detection", value=True)
        st.toggle("Encoded Payload Detection", value=True)
        st.selectbox("Default Sensitivity", ["low","medium","high"], index=1)
        st.number_input("Max Bulk URLs", min_value=1, max_value=200, value=50)

    with st.expander("🗄️ Database Maintenance"):
        col1, col2, col3 = st.columns(3)
        with col1:
            if st.button("🧹 Vacuum DB"):
                db.vacuum()
                st.success("Database optimized!")
        with col2:
            if st.button("🗑️ Clear History"):
                db.clear_all_scans()
                st.success("History cleared (demo data kept)")
        with col3:
            if st.button("☠️ RESET ALL DATA", type="secondary"):
                db.clear_everything()
                db._seed_demo_data()
                st.success("Database reset with demo data")
        st.caption(f"Database size: {db.get_db_size()} KB  |  Total scans: {db.count_scans()}")

    with st.expander("ℹ️ About"):
        st.markdown("""
        **ThreatScan v2.0** — AI-Powered Malicious URL Detection  
        **Stack:** Python · Streamlit · SQLite · Claude AI  
        **Detection:** 13-layer heuristic engine  
        **AI Model:** claude-sonnet-4-20250514  
        
        Built for academic lab presentation.
        """)
