import streamlit as st
import pandas as pd
import plotly.express as px
from pathlib import Path

# Page configuration
st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# Custom SOC dashboard styling
st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}

[data-testid="stHeader"] {
    background-color: #0b1120;
}

[data-testid="stSidebar"] {
    background-color: #111c30;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

h1, h2, h3 {
    color: #e2e8f0 !important;
}

[data-testid="stMetric"] {
    background-color: #17243a;
    border: 1px solid #263b59;
    padding: 20px;
    border-radius: 12px;
}

[data-testid="stMetricLabel"] {
    color: #94a3b8;
}

[data-testid="stMetricValue"] {
    color: #38bdf8;
}

[data-testid="stDataFrame"] {
    border: 1px solid #263b59;
    border-radius: 10px;
}

hr {
    border-color: #263b59;
}
</style>
""", unsafe_allow_html=True)


st.title("🛡️ Security Operations Dashboard")
st.caption("Security Log Monitoring and Analysis")

# Locate sample log file
project_folder = Path(__file__).parent
log_file = project_folder / "data" / "sample_logs.csv"

try:
    # Load logs
    df = pd.read_csv(log_file)

    # Validate required columns
    required_columns = {
        "timestamp", "username", "event_type", "status", "source"
    }

    if not required_columns.issubset(df.columns):
        st.error("CSV file is missing required columns.")
        st.stop()

    # Sidebar navigation and filters
    st.sidebar.title("🛡️ CYBER SENTINEL")
    st.sidebar.caption("Security Operations Center")
    st.sidebar.divider()

    st.sidebar.subheader("Navigation")
    page = st.sidebar.radio(
        "Select a section",
        ["Overview", "Security Events", "Account Analysis"]
    )

    st.sidebar.divider()
    st.sidebar.subheader("Event Filters")

    status_filter = st.sidebar.selectbox(
        "Login Status",
        ["All", "Success", "Failed"]
    )

    username_options = ["All"] + sorted(
        df["username"].dropna().astype(str).unique().tolist()
    )

    username_filter = st.sidebar.selectbox(
        "Username",
        username_options
    )

    if status_filter != "All":
        df = df[
            df["status"].str.strip().str.lower()
            == status_filter.lower()
        ]

    if username_filter != "All":
        df = df[
            df["username"].astype(str) == username_filter
        ]


    # Calculate login statistics
    total_events = len(df)

    successful = (
        df["status"].str.strip().str.lower() == "success"
    ).sum()

    failed = (
        df["status"].str.strip().str.lower() == "failed"
    ).sum()

    # Detect accounts with repeated failed logins
    failed_events = df[
        df["status"].str.strip().str.lower() == "failed"
    ]

    failed_by_user = failed_events.groupby("username").size()

    suspicious_accounts = failed_by_user[
        failed_by_user >= 3
    ]

    # Summary metrics

    # Dashboard pages

    if page == "Overview":

        st.subheader("Security Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Events", total_events)
        col2.metric("Successful Logins", successful)
        col3.metric("Failed Logins", failed)
        col4.metric("Accounts to Review", len(suspicious_accounts))

        st.divider()

        st.subheader("Accounts Requiring Review")

        if not suspicious_accounts.empty:
            for username, count in suspicious_accounts.items():
                st.warning(
                    f"{username}: {count} failed login attempts"
                )
        else:
            st.success("No accounts met the review threshold.")

        st.subheader("Login Activity")

        chart_data = pd.DataFrame({
            "Status": ["Successful", "Failed"],
            "Count": [successful, failed]
        })

        fig = px.bar(
            chart_data,
            x="Status",
            y="Count",
            color="Status",
            title="Login Results",
            template="plotly_dark"
        )

        st.plotly_chart(fig, use_container_width=True)

    elif page == "Security Events":

        st.subheader("Security Event Timeline")

        st.write(f"Displaying {len(df)} events.")

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

    elif page == "Account Analysis":

        st.subheader("Account Security Analysis")

        if not failed_by_user.empty:

            account_data = failed_by_user.reset_index()
            account_data.columns = ["Username", "Failed Attempts"]

            fig = px.bar(
                account_data,
                x="Username",
                y="Failed Attempts",
                color="Failed Attempts",
                title="Failed Logins by Account",
                template="plotly_dark"
            )

            st.plotly_chart(fig, use_container_width=True)

            st.dataframe(
                account_data,
                use_container_width=True,
                hide_index=True
            )

        else:
            st.success("No failed login attempts in the selected data.")

except FileNotFoundError:
    st.error("Sample log file not found.")

except (KeyError, AttributeError) as error:
    st.error(f"Invalid log data: {error}")
