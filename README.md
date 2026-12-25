<p align="center"><a href="https://github.com/aris-radio"><img src="https://raw.githubusercontent.com/aris-radio/.github/main/brand/banner.svg" alt="ARIS Radio. One open language for every device." width="100%"></a></p>

# lib-protoarisr-c

The whole ARIS network in a few C files: nodes that find each other, choose routes, forward for each other, encrypt, repeat what is lost and carry messages
between networks that never meet. No operating system, no dynamic memory, any radio.

**[See it running in your browser](https://aris-radio.github.io/arisr-live/)** · [The book](https://aris-radio.github.io/documentation/) ·
[Use a module instead](https://github.com/aris-radio/lib-arisr-c)

```c
#include "arisr_node.h"

arisr_node_init(&node, &cfg, &ops, ctx, saved_counter, millis());
arisr_node_send(&node, 0, &dest, 1, data, len, ARISR_SEND_RELIABLE, millis());
/* in the main loop */
arisr_node_poll(&node, millis());
```

You give it six functions (send these bytes, is the channel busy, a random number, store a counter, a message arrived, something happened) and call it when
your radio receives.

| File | What it does |
|---|---|
| `arisr_node.h` | The network: discovery, routes, acknowledgements, fragments, protection against replays, change of key, roles |
| `arisr_frame.h` | Writes chunks of protocol v3 and reads v1, v2 and v3. Checks every size before reading |
| `arisr_sec.h` | AES-128-GCM, CMAC, key derivation |
| `arisr_region.h` | Channel plans, time on air, and the description of **radios that are not LoRa** |
| `sim/` | Up to 128 real nodes over a modelled channel. The same code runs in the web page |

## Try it

```bash
make -j test        # needs only a C compiler
make -C test conformance     # in front of the examiner of the standard, with the repository documentation next to this one
```

## Any radio

LoRa is the default. For another one, say how long a chunk takes and how much signal it needs:

```c
cfg.phy = &arisr_phy_fsk50;     /* open FSK at 50 kbit/s, already here. Or your own arisr_phy_t */
cfg.link_b = &other;            /* arisr_link_t: the second network has a radio of its own, with another profile and duty cycle */
```

[How to write the driver of a radio](https://aris-radio.github.io/documentation/inside/radios.html).

## Size

A node takes about 13 KB of RAM with 24 neighbours, less if you lower `ARISR_MAX_MSG` and `ARISR_MAX_PEERS`. Set `ARISR_MAX_PEERS` to the number of nodes of the network or
more: beyond that, unknown destinations are flooded and delivery is slower (with 100 simulated nodes, 47 of 56 messages within 8 s with 24 entries, and
56 of 56 with 128).

One channel is shared by everybody. In a simulated EU868 network of 60 nodes with LoRa, a message every 30 s across several hops arrives 98 to 99 % of the time.
Sending without pause is more than the band allows, and about a third is lost.

## State

Tested with unit tests, fuzzing, simulation and, inside the firmware, in emulated boards. [State of each part](https://aris-radio.github.io/documentation/status.html).

> [!WARNING]
> The original functions `ARISR_proto_parse` and `ARISR_proto_recv` trust the sizes written in what they receive. With data from the radio use
> `ARISR_proto_parse_n`, `ARISR_proto_recv_n` or `arisr_frame_decode`. They are described in [docs/API-V1.md](docs/API-V1.md).

[Contributing](https://github.com/aris-radio/.github/blob/main/CONTRIBUTING.md) · [Security](https://github.com/aris-radio/.github/blob/main/SECURITY.md) · GPL-2.0-or-later
