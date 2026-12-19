// Identical interface, different benign build identities.
extern "C" __declspec(dllexport) int SensorVersion() noexcept {
    return SENSOR_ID;
}
