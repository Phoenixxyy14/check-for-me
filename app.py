import html

import streamlit as st

from checker import run_check

st.set_page_config(page_title="Link Checker", layout="centered")

st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,500;1,400;1,500&family=Inter:wght@400;500&display=swap');
.stApp {background: radial-gradient(ellipse at 90% -10%, #1d1d1d 0%, #0a0a0a 55%); color:#ededed; font-family:'Inter',sans-serif;}
header[data-testid="stHeader"], #MainMenu, footer {display:none;}
.block-container {max-width:680px; padding-top:5rem;}
.eyebrow {font-size:.8rem; color:#8a8a8a; letter-spacing:.08em; text-transform:uppercase;}
.title {font-family:'Cormorant Garamond',serif; font-size:3.2rem; line-height:1.1; margin:.6rem 0 1rem 0; color:#f2f2f2;}
.title em {font-style:italic;}
.sub {color:#9a9a9a; font-size:1rem; line-height:1.6; margin-bottom:2.5rem;}
div[data-baseweb="input"], div[data-baseweb="input"] > div {background:transparent !important; border:none !important;}
.stTextInput input {background:transparent !important; color:#ededed !important; border:none !important; border-bottom:1px solid #3a3a3a !important; border-radius:0 !important; font-size:1.15rem; padding:.8rem 0;}
.stButton > button {background:#ededed; color:#0a0a0a; border:none; border-radius:999px; padding:.6rem 1.8rem; font-weight:500;}
.stButton > button:hover {background:#ffffff; color:#0a0a0a;}
hr.line {border:none; border-top:1px solid #262626; margin:2rem 0;}
.verdict {font-family:'Cormorant Garamond',serif; font-size:3rem; font-style:italic; color:#f5f5f5; margin:.2rem 0;}
.reason {color:#bdbdbd; font-size:.98rem; line-height:1.7; margin:.2rem 0;}
.sig {display:flex; justify-content:space-between; padding:.7rem 0; border-bottom:1px solid #1f1f1f; font-size:.95rem;}
.sig span:first-child {color:#8a8a8a;}
.src {padding:1rem 0; border-bottom:1px solid #1f1f1f;}
.src a {color:#ededed; text-decoration:none; font-weight:500;}
.src .meta {color:#777; font-size:.8rem; margin:.2rem 0;}
.src .ex {color:#a5a5a5; font-size:.9rem; line-height:1.55;}
.note {color:#777; font-size:.85rem; line-height:1.6; margin-top:2rem;}
</style>
""",
    unsafe_allow_html=True,
)

st.markdown(
    """
<div class="eyebrow">A public-record link checker</div>
<div class="title">Is this domain <em>still</em> malicious?</div>
<div class="sub">Paste a link or domain. We read public records, reputation lists and
recent reports. We never visit the link.</div>
""",
    unsafe_allow_html=True,
)

user_input = st.text_input(
    "Domain or link",
    placeholder="example.com or https://example.com/login",
    label_visibility="collapsed",
)
go = st.button("Check")


def vt_text(vt):
    if vt is None:
        return "Unavailable"
    if vt.get("not_found"):
        return "No report"
    n = vt.get("malicious", 0) + vt.get("suspicious", 0)
    return f"{n} engine(s) flagged" if n else "No engines flagged"


def sb_text(sb):
    if sb is None:
        return "Unavailable"
    return "Listed" if sb else "Not listed"

@st.cache_data(ttl=3600, show_spinner=False)
def cached_check(text):
    return run_check(text)


if "uses" not in st.session_state:
    st.session_state.uses = 0

if go and user_input.strip():
    if st.session_state.uses >= 5:
        st.markdown(
            '<div class="reason">That is 5 checks for this session. Come back later.</div>',
            unsafe_allow_html=True,
        )
        st.stop()
    st.session_state.uses += 1
    with st.spinner("Reading public records..."):
        res = cached_check(user_input)

    host, domain = res["host"], res["domain"]


    host, domain = res["host"], res["domain"]
    headline = res["verdict"].split(" - ")[0].capitalize()

    st.markdown('<hr class="line">', unsafe_allow_html=True)
    st.markdown(f'<div class="eyebrow">{html.escape(host)}</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="verdict">{html.escape(headline)}</div>', unsafe_allow_html=True)
    if res["reasons"]:
        for reason in res["reasons"]:
            st.markdown(f'<div class="reason">{html.escape(reason)}</div>', unsafe_allow_html=True)
    else:
        st.markdown(
            '<div class="reason">Nothing in the public record pointed to a problem.</div>',
            unsafe_allow_html=True,
        )

    age = res["age"]
    age_label = "Domain age" if host == domain else f"Age of {domain}"
    age_text = f"{age:,} days" if age is not None else "Unknown"
    rows = [
        (age_label, age_text),
        ("VirusTotal", vt_text(res["vt"])),
        ("Google Safe Browsing", sb_text(res["sb"])),
        ("Recent public reports", str(len(res["mentions"]))),
    ]
    st.markdown('<div style="margin-top:2rem"></div>', unsafe_allow_html=True)
    for label, value in rows:
        st.markdown(
            f'<div class="sig"><span>{html.escape(label)}</span><span>{html.escape(value)}</span></div>',
            unsafe_allow_html=True,
        )

    if res["mentions"]:
        st.markdown(
            '<div class="eyebrow" style="margin-top:2.5rem">Sources</div>',
            unsafe_allow_html=True,
        )
        for r in res["mentions"]:
            date = (r["date"] or "")[:10]
            st.markdown(
                f"""<div class="src">
<a href="{html.escape(r['url'])}" target="_blank">{html.escape(r['title'] or r['url'])}</a>
<div class="meta">{html.escape(date)}</div>
<div class="ex">{html.escape(r['excerpt'][:220])}</div></div>""",
                unsafe_allow_html=True,
            )

    st.markdown(
        '<div class="note">No flags does not mean safe. A brand-new threat may not be reported yet. '
        'Treat this as one signal, not a guarantee.</div>',
        unsafe_allow_html=True,
    )
