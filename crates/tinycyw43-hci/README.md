# TinyCYW43 HCI port

**Experimental.** A no_std, fixed-buffer HCI transport over TinyCYW43 controller slots. The default feature implements TinyBLE's borrowed HCI trait. The raw port is available with `default-features = false`. This transport neither supplies entropy nor enables pairing.
