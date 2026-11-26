import json
import os
import requests

SUPERSET_URL = os.environ.get("SUPERSET_URL", "http://localhost:8088")
USERNAME = os.environ.get("SUPERSET_USER", "admin")
PASSWORD = os.environ.get("SUPERSET_ADMIN_PASSWORD", "Admin123!Safe")


def main():
    s = requests.Session()
    login_resp = s.post(
        f"{SUPERSET_URL}/api/v1/security/login",
        json={"username": USERNAME, "password": PASSWORD, "provider": "db", "refresh": True},
        timeout=15,
    )
    login_resp.raise_for_status()
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    csrf_resp = s.get(f"{SUPERSET_URL}/api/v1/security/csrf_token/", headers=headers, timeout=15)
    if csrf_resp.ok:
        headers["X-CSRFToken"] = csrf_resp.json()["result"]

    # 1. Locate PostgreSQL database connection (create if missing)
    dbs = s.get(f"{SUPERSET_URL}/api/v1/database/", headers=headers, timeout=15).json().get("result", [])
    db_id = None
    for d in dbs:
        if "postgres" in d.get("database_name", "").lower() or "honeytrap" in d.get("database_name", "").lower():
            db_id = d["id"]
            break

    if db_id is None:
        pg_user = os.environ.get("POSTGRES_USER", "data_engineer")
        pg_pass = os.environ.get("POSTGRES_PASSWORD", "change-me-secure-password")
        pg_db = os.environ.get("POSTGRES_DB", "analytics_db")
        db_resp = s.post(
            f"{SUPERSET_URL}/api/v1/database/",
            headers=headers,
            json={
                "database_name": "HoneyTrap Analytics DB",
                "sqlalchemy_uri": f"postgresql+psycopg2://{pg_user}:{pg_pass}@postgres:5432/{pg_db}",
                "expose_in_sqllab": True,
            },
            timeout=15,
        )
        db_resp.raise_for_status()
        db_id = db_resp.json()["id"]

    print(f"Using Database ID: {db_id}")

    # 2. Register Datasets (idempotent lookup)
    existing_ds = {
        d["table_name"]: d["id"]
        for d in s.get(f"{SUPERSET_URL}/api/v1/dataset/?q=(page_size:100)", headers=headers, timeout=15).json().get("result", [])
    }

    target_tables = [
        "v_merged_threat_analytics",
        "v_attack_timeline",
        "v_decoy_distribution",
        "v_top_attackers",
        "v_synthetic_vs_decoy",
        "speed_security_alerts",
    ]
    ds_ids = {}
    for tbl in target_tables:
        if tbl in existing_ds:
            ds_ids[tbl] = existing_ds[tbl]
            s.put(f"{SUPERSET_URL}/api/v1/dataset/{ds_ids[tbl]}/refresh", headers=headers, timeout=15)
        else:
            r = s.post(
                f"{SUPERSET_URL}/api/v1/dataset/",
                headers=headers,
                json={"database": db_id, "schema": "public", "table_name": tbl},
                timeout=15,
            )
            r.raise_for_status()
            ds_ids[tbl] = r.json()["id"]
        print(f"Dataset ready: {tbl} -> ID {ds_ids[tbl]}")

    existing_charts = {
        c["slice_name"]: c["id"]
        for c in s.get(f"{SUPERSET_URL}/api/v1/chart/?q=(page_size:100)", headers=headers, timeout=15).json().get("result", [])
    }

    def metric_sum(col):
        return {
            "expressionType": "SIMPLE",
            "column": {"column_name": col},
            "aggregate": "SUM",
            "label": f"SUM({col})",
        }

    def upsert_chart(name, viz_type, table_name, params, query_spec):
        ds_id = ds_ids[table_name]
        params_full = dict(params)
        params_full["datasource"] = f"{ds_id}__table"
        params_full["viz_type"] = viz_type

        query_context = {
            "datasource": {"id": ds_id, "type": "table"},
            "force": False,
            "queries": [query_spec],
            "form_data": params_full,
            "result_format": "json",
            "result_type": "full",
        }

        payload = {
            "slice_name": name,
            "viz_type": viz_type,
            "datasource_id": ds_id,
            "datasource_type": "table",
            "params": json.dumps(params_full),
            "query_context": json.dumps(query_context),
        }
        if name in existing_charts:
            cid = existing_charts[name]
            r = s.put(f"{SUPERSET_URL}/api/v1/chart/{cid}", headers=headers, json=payload, timeout=15)
            r.raise_for_status()
        else:
            r = s.post(f"{SUPERSET_URL}/api/v1/chart/", headers=headers, json=payload, timeout=15)
            r.raise_for_status()
            cid = r.json()["id"]
        print(f"Chart ready: {name} (ID {cid})")
        return cid

    # 3. Create 6 Presentation Charts with full query_context
    c_kpi = upsert_chart(
        "Total Unified Events (Batch + Speed)",
        "big_number_total",
        "v_merged_threat_analytics",
        {
            "metric": metric_sum("total_events"),
            "header_font_size": 0.4,
            "subheader": "Combined Synthetic + Live Decoy Telemetry",
            "subheader_font_size": 0.15,
            "y_axis_format": "SMART_NUMBER",
        },
        {
            "metrics": [metric_sum("total_events")],
            "orderby": [[metric_sum("total_events"), False]],
        },
    )

    c_origin = upsert_chart(
        "Synthetic Generator vs. Live Decoy Traps",
        "pie",
        "v_synthetic_vs_decoy",
        {
            "groupby": ["traffic_origin"],
            "metric": metric_sum("total_events"),
            "donut": True,
            "show_labels": True,
            "show_legend": True,
            "label_type": "key_value_percent",
            "row_limit": 100,
        },
        {
            "columns": ["traffic_origin"],
            "metrics": [metric_sum("total_events")],
            "orderby": [[metric_sum("total_events"), False]],
            "row_limit": 100,
        },
    )

    c_decoys = upsert_chart(
        "Attacks by Decoy Type (SSH vs API vs Web)",
        "pie",
        "v_decoy_distribution",
        {
            "groupby": ["decoy_type"],
            "metric": metric_sum("total_events"),
            "donut": True,
            "show_labels": True,
            "show_legend": True,
            "label_type": "key_value_percent",
            "row_limit": 100,
        },
        {
            "columns": ["decoy_type"],
            "metrics": [metric_sum("total_events")],
            "orderby": [[metric_sum("total_events"), False]],
            "row_limit": 100,
        },
    )

    c_timeline = upsert_chart(
        "Attack Velocity Over Time (BATCH vs SPEED)",
        "echarts_area",
        "v_attack_timeline",
        {
            "x_axis": "metric_time",
            "time_grain_sqla": "PT1M",
            "metrics": [metric_sum("event_count"), metric_sum("high_risk_count")],
            "groupby": ["layer_source"],
            "row_limit": 1000,
            "show_legend": True,
            "rich_tooltip": True,
        },
        {
            "columns": [
                {"timeGrain": "PT1M", "columnType": "BASE_AXIS", "sqlExpression": "metric_time", "label": "metric_time", "expressionType": "SQL"},
                "layer_source",
            ],
            "metrics": [metric_sum("event_count"), metric_sum("high_risk_count")],
            "orderby": [[metric_sum("event_count"), False]],
            "row_limit": 1000,
        },
    )

    c_attackers = upsert_chart(
        "Top 10 High-Risk Threat Actors (Synthetic & Decoy IPs)",
        "echarts_timeseries_bar",
        "v_top_attackers",
        {
            "x_axis": "entity_key",
            "metrics": [metric_sum("total_high_risk_events"), metric_sum("total_auth_failures")],
            "orderby": [[metric_sum("total_high_risk_events"), False]],
            "row_limit": 10,
            "show_legend": True,
            "orientation": "vertical",
        },
        {
            "columns": ["entity_key"],
            "metrics": [metric_sum("total_high_risk_events"), metric_sum("total_auth_failures")],
            "orderby": [[metric_sum("total_high_risk_events"), False]],
            "row_limit": 10,
        },
    )

    c_alerts = upsert_chart(
        "Live Speed-Layer Security Alerts Feed",
        "table",
        "speed_security_alerts",
        {
            "query_mode": "raw",
            "all_columns": ["alert_time", "entity_key", "threat_category", "severity", "source_type", "description"],
            "order_by_cols": [["alert_time", False]],
            "row_limit": 25,
            "page_length": 10,
            "include_search": True,
        },
        {
            "columns": ["alert_time", "entity_key", "threat_category", "severity", "source_type", "description"],
            "orderby": [["alert_time", False]],
            "row_limit": 25,
        },
    )

    # 4. Build Dashboard layout
    position = {
        "DASHBOARD_VERSION_KEY": "v2",
        "ROOT_ID": {"type": "ROOT", "id": "ROOT_ID", "children": ["GRID_ID"]},
        "GRID_ID": {
            "type": "GRID",
            "id": "GRID_ID",
            "children": ["ROW-1", "ROW-2", "ROW-3", "ROW-4"],
            "parents": ["ROOT_ID"],
        },
        "HEADER_ID": {
            "id": "HEADER_ID",
            "type": "HEADER",
            "meta": {"text": "HoneyTrap Security Operations Center (Lambda Architecture)"},
        },
        "ROW-1": {"type": "ROW", "id": "ROW-1", "children": ["CHART-KPI", "CHART-ORIGIN", "CHART-DECOYS"], "meta": {"background": "BACKGROUND_TRANSPARENT"}},
        "ROW-2": {"type": "ROW", "id": "ROW-2", "children": ["CHART-TIMELINE"], "meta": {"background": "BACKGROUND_TRANSPARENT"}},
        "ROW-3": {"type": "ROW", "id": "ROW-3", "children": ["CHART-ATTACKERS"], "meta": {"background": "BACKGROUND_TRANSPARENT"}},
        "ROW-4": {"type": "ROW", "id": "ROW-4", "children": ["CHART-ALERTS"], "meta": {"background": "BACKGROUND_TRANSPARENT"}},
        "CHART-KPI": {"type": "CHART", "id": "CHART-KPI", "children": [], "meta": {"width": 4, "height": 50, "chartId": c_kpi}},
        "CHART-ORIGIN": {"type": "CHART", "id": "CHART-ORIGIN", "children": [], "meta": {"width": 4, "height": 50, "chartId": c_origin}},
        "CHART-DECOYS": {"type": "CHART", "id": "CHART-DECOYS", "children": [], "meta": {"width": 4, "height": 50, "chartId": c_decoys}},
        "CHART-TIMELINE": {"type": "CHART", "id": "CHART-TIMELINE", "children": [], "meta": {"width": 12, "height": 55, "chartId": c_timeline}},
        "CHART-ATTACKERS": {"type": "CHART", "id": "CHART-ATTACKERS", "children": [], "meta": {"width": 12, "height": 55, "chartId": c_attackers}},
        "CHART-ALERTS": {"type": "CHART", "id": "CHART-ALERTS", "children": [], "meta": {"width": 12, "height": 60, "chartId": c_alerts}},
    }

    dash_title = "HoneyTrap Security Operations Center (Lambda Architecture)"
    dash_payload = {
        "dashboard_title": dash_title,
        "published": True,
        "position_json": json.dumps(position),
        "json_metadata": json.dumps({
            "refresh_frequency": 10,
            "color_scheme": "supersetColors",
            "timed_refresh_immune_slices": [],
        }),
    }

    existing_dashes = {
        d["dashboard_title"]: d["id"]
        for d in s.get(f"{SUPERSET_URL}/api/v1/dashboard/?q=(page_size:100)", headers=headers, timeout=15).json().get("result", [])
    }

    if dash_title in existing_dashes:
        dash_id = existing_dashes[dash_title]
        r = s.put(f"{SUPERSET_URL}/api/v1/dashboard/{dash_id}", headers=headers, json=dash_payload, timeout=15)
        r.raise_for_status()
    else:
        r = s.post(f"{SUPERSET_URL}/api/v1/dashboard/", headers=headers, json=dash_payload, timeout=15)
        r.raise_for_status()
        dash_id = r.json()["id"]

    for cid in [c_kpi, c_origin, c_decoys, c_timeline, c_attackers, c_alerts]:
        s.put(f"{SUPERSET_URL}/api/v1/chart/{cid}", headers=headers, json={"dashboards": [dash_id]}, timeout=15)

    print(f"\nSUCCESS! Dashboard ready at: {SUPERSET_URL}/superset/dashboard/{dash_id}/")


if __name__ == "__main__":
    main()
