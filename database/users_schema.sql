
CREATE TABLE IF NOT EXISTS network_users (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    username VARCHAR(255) NOT NULL UNIQUE,

    role VARCHAR(20) NOT NULL
        CHECK (role IN (
            'STAFF', 'STUDENT', 'GUEST'
        )),

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()

);

CREATE TABLE IF NOT EXISTS user_device_bindings (

    user_id BIGINT NOT NULL
        REFERENCES network_users(id),

    device_id BIGINT NOT NULL
        REFERENCES devices(id),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (user_id, device_id)

);
