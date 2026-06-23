"""
NVML-ADAPTER - Conservative GPU telemetry adapter preferring NVML when present.
"""

from __future__ import annotations

import subprocess


class NVMLAdapter:
    def detect(self) -> dict[str, object]:
        try:
            import pynvml  # type: ignore

            return {"available": True, "mode": "pynvml", "module": pynvml.__name__}
        except Exception:
            pass

        try:
            subprocess.check_output(["nvidia-smi", "-L"], text=True, stderr=subprocess.DEVNULL)
            return {"available": True, "mode": "nvidia-smi"}
        except Exception:
            return {"available": False, "mode": "none"}

    def snapshot(self) -> dict[str, object]:
        detection = self.detect()
        if not detection["available"]:
            return {"available": False, "devices": [], "driver_version": "", "mode": "none"}

        if detection["mode"] == "pynvml":
            return self._snapshot_pynvml()
        return self._snapshot_nvidia_smi()

    def _snapshot_pynvml(self) -> dict[str, object]:
        import pynvml  # type: ignore

        pynvml.nvmlInit()
        devices: list[dict[str, object]] = []
        try:
            count = pynvml.nvmlDeviceGetCount()
            driver = pynvml.nvmlSystemGetDriverVersion().decode("utf-8")
            for index in range(count):
                handle = pynvml.nvmlDeviceGetHandleByIndex(index)
                mem = pynvml.nvmlDeviceGetMemoryInfo(handle)
                util = pynvml.nvmlDeviceGetUtilizationRates(handle)
                temp = pynvml.nvmlDeviceGetTemperature(handle, pynvml.NVML_TEMPERATURE_GPU)
                power = None
                try:
                    power = round(pynvml.nvmlDeviceGetPowerUsage(handle) / 1000, 2)
                except Exception:
                    power = None
                throttling = []
                try:
                    reasons = int(pynvml.nvmlDeviceGetCurrentClocksThrottleReasons(handle))
                    if reasons:
                        throttling.append(hex(reasons))
                except Exception:
                    pass
                devices.append(
                    {
                        "index": index,
                        "name": pynvml.nvmlDeviceGetName(handle).decode("utf-8"),
                        "gpu_utilization": float(util.gpu),
                        "memory_used_mb": round(mem.used / (1024 * 1024), 1),
                        "memory_total_mb": round(mem.total / (1024 * 1024), 1),
                        "temperature_c": float(temp),
                        "power_draw_w": power,
                        "driver_version": driver,
                        "throttling": throttling,
                    }
                )
            return {"available": True, "mode": "pynvml", "driver_version": driver, "devices": devices}
        finally:
            try:
                pynvml.nvmlShutdown()
            except Exception:
                pass

    def _snapshot_nvidia_smi(self) -> dict[str, object]:
        try:
            output = subprocess.check_output(
                [
                    "nvidia-smi",
                    "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,driver_version",
                    "--format=csv,noheader,nounits",
                ],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            return {"available": False, "devices": [], "driver_version": "", "mode": "nvidia-smi"}

        devices: list[dict[str, object]] = []
        driver_version = ""
        for line in output.splitlines():
            parts = [part.strip() for part in line.split(",")]
            if len(parts) < 8:
                continue
            driver_version = parts[7]
            devices.append(
                {
                    "index": int(parts[0]),
                    "name": parts[1],
                    "gpu_utilization": float(parts[2]),
                    "memory_used_mb": float(parts[3]),
                    "memory_total_mb": float(parts[4]),
                    "temperature_c": float(parts[5]),
                    "power_draw_w": float(parts[6]) if parts[6] else None,
                    "driver_version": driver_version,
                    "throttling": [],
                }
            )
        return {"available": bool(devices), "mode": "nvidia-smi", "driver_version": driver_version, "devices": devices}
