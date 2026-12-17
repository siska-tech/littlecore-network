# TinyCYW43

**Experimental.** Executor-independent CYW43439 host driver. The no_std core uses caller-owned fixed-capacity frame pools and forbids unsafe code. It supports Wi-Fi data/control, WPA2 join and scan, and exposes controller HCI transport facilities. For a super-loop use `run_init_blocking` and `Runner::poll`. Embassy or another executor can drive `run_init` with an `AsyncBus`. The `tinycyw43-embassy-net` adapter exposes the Embassy network driver interface. `cargo run -p tinycyw43 --example minimal_poll --locked` runs a firmware-free example.

## Firmware

Obtain the board-specific Wi-Fi firmware, CLM, NVRAM and optional Bluetooth patch from a vendor or authorized board SDK distribution under terms that cover the intended board and use. Start with Raspberry Pi's Pico SDK and the pinned CYW43-driver submodule for Pico boards. Confirm the license and board-specific NVRAM with the supplier before embedding these locally. Maintainers of this repository do not redistribute or mirror the assets. Supply the validated inputs to the driver through the application. [Raspberry Pi wireless licensing](https://www.raspberrypi.com/documentation/microcontrollers/pico-series.html#wireless-software-licensing) · [Pico SDK](https://github.com/raspberrypi/pico-sdk)

## Evidence

Run the packaged host integration tests with `cargo test --locked --features mock`. The production build leaves `mock` disabled by default.

Pico W integration at TinyCYW43 `e07bcc5` and TinyBLE `374c1fb` passed the seven measured Wi-Fi/BLE profiles and a 600 s soak. The broader LittleDOʳS HW0–HW10 campaign passed at the baseline and relevant Wi-Fi/BLE/soak paths were repeated following the bus sleep/wake change. Soak observations include 275/275 TCP, 272/275 UDP, 92/92 MQTT, 55/55 sleep/wake, zero bus faults and zero pool leaks. These measurements apply to that integration and its firmware configuration. Pico 2 W is HW-PENDING.

Host and ARM verification applies to the tested builds and inputs. Firmware redistribution rights and product qualification are separate. See [NOTICE](NOTICE.md).
