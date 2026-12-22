CREATE TABLE IF NOT EXISTS security_alert_actions (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(id),

    operator_name TEXT NOT NULL,

    previous_status VARCHAR(20) NOT NULL,

    new_status VARCHAR(20) NOT NULL,

    note TEXT NOT NULL,

    action_time TIMESTAMPTZ NOT NULL DEFAULT NOW()

);
