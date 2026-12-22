# Device groups in Home Assistant

A device group (the **Groups** page) is true or false by a rule over several devices, for example
"none of our phones is here". Net Sentry sends each group to Home Assistant over MQTT, using Home
Assistant's [MQTT discovery](https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery), so no custom
plugin or YAML sensor is needed.

## Setup

1. In Home Assistant, install an MQTT broker (the Mosquitto add-on) and add the **MQTT** integration. Create a
   user for Net Sentry.
2. In Net Sentry's `config.yaml`, then restart the collector and the dashboard:

   ```yaml
   mqtt:
     enabled: true
     broker_host: "homeassistant.local"
     broker_port: 1883
     username: "net-sentry"
     password: "..."
   ```

3. Add a group on the **Groups** page. Within a minute a **Net Sentry** device appears under the MQTT
   integration, with one `binary_sensor` per group: `on` while the rule holds.

The connection is not encrypted: keep the broker on your own network.

## Example: vacuum while nobody is home

Create a group "Nobody home" with the rule *None of them is here* and everyone's phone, then in Home
Assistant (check the entity names in your installation):

```yaml
automation:
  - alias: Vacuum when everyone left
    triggers:
      - trigger: state
        entity_id: binary_sensor.net_sentry_nobody_home
        to: "on"
    actions:
      - action: vacuum.start
        target:
          entity_id: vacuum.robot
  - alias: Dock the vacuum when someone returns
    triggers:
      - trigger: state
        entity_id: binary_sensor.net_sentry_nobody_home
        to: "off"
    actions:
      - action: vacuum.return_to_base
        target:
          entity_id: vacuum.robot
```

`to: "on"` and `to: "off"` matter: when Net Sentry or its collector stops, the sensor becomes `unavailable`
after three minutes, which must not count as someone coming or going.

## How presence is decided

- A device is **away** once it has not been seen for the group's "away after" time, counting only time the
  collector was running. It is back at its next sighting. The dashboard checks every 30 seconds.
- Phones save power by going quiet. If a group turns "away" while you are at home, raise the time. A router
  connection (FRITZ!Box or ASUS) is steadier evidence than pings.
- Phones use a private Wi-Fi address per network. Keep it fixed for your home network, or the phone shows up
  as a new device.
