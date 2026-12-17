# TinyCYW43 LittleCore adapter

**Experimental.** Borrowed Wi-Fi frame slots connect to LittleCore-Network through closure-based adapters or the default network-stack feature. The crate is no_std, allocation-free and forbids unsafe code. The host integration tests exercise the network adapter using a mock controller. Use the standalone TinyCYW43 core for a custom super-loop. Product stack calls retain the network's qualified randomness requirements.
