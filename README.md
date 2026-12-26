# Mini-TCP: Reliable File Transfer over UDP

A Python implementation of a TCP-like reliable file transfer protocol built on top of UDP. The project demonstrates how reliability, acknowledgments, retransmissions, congestion control, flow control, and file-integrity verification can be implemented at the application layer without using TCP sockets.

## Overview

The project consists of two main programs:

- **Sender (`sender.py`)** — reads a file, divides it into packets, transmits them, processes acknowledgments, and retransmits data when necessary.
- **Receiver (`receiver.py`)** — accepts incoming packets, handles packet ordering and acknowledgments, reconstructs the original file, and verifies its integrity.

A simulated network channel makes it possible to experiment with packet loss, corruption, delay, and packet reordering.

## Features

- UDP-based communication (no TCP sockets).
- Custom packet format with sequence numbers, acknowledgment numbers, flags, advertised receive window, payload length, and checksum.
- Connection establishment and termination using TCP-inspired control exchanges.
- Multiple transfer modes:
  - **Raw** — basic UDP transfer without reliable data retransmission.
  - **Stop-and-Wait** — sends one data packet at a time and waits for its acknowledgment.
  - **Go-Back-N (GBN)** — uses cumulative acknowledgments and retransmits outstanding packets after loss.
  - **Selective Repeat (SR)** — buffers out-of-order packets and retransmits only packets that have not been acknowledged.
- Network impairment simulation:
  - Packet loss
  - Packet corruption
  - Transmission delay
  - Packet reordering
- Retransmission timeout (RTO) estimation using smoothed RTT and RTT deviation.
- Congestion control with Slow Start, Congestion Avoidance, and Fast Recovery.
- Flow control using the receiver-advertised window and Zero Window Probes.
- TCP Tahoe and TCP Reno congestion-control comparison.
- Optional live dashboard for congestion-window and goodput visualization.
- SHA-256 file-integrity verification.
- Transfer statistics, including packet counts, retransmissions, timeouts, completion time, throughput, and goodput.

## Project Structure

```text
p2/
├── sender.py             # Interactive sender and transfer logic
├── receiver.py           # Receiver, packet processing, and file reconstruction
├── protocol.py           # Packet structure, encoding, decoding, and checksum
├── channel.py             # Network impairment simulation
├── congestion.py          # Congestion-control implementation
├── rto.py                 # RTT and retransmission-timeout estimator
├── test_receiver.py       # Receiver and packet-handling unit tests
├── sample.bin             # Sample file for transfer experiments
├── test_results.txt       # Recorded test output
├── tahoe_vs_reno.png      # Tahoe/Reno comparison plot
└── dashboard_final.png   # Example dashboard output
```

## Requirements

- Python **3.10 or later**
- Matplotlib (required only for plots and the live dashboard)

The core sender, receiver, protocol, channel, congestion-control, and RTO modules use the Python standard library. Matplotlib is an optional dependency for visualization.

### Installation

Clone the repository and move into the project directory:

```bash
git clone <YOUR_REPOSITORY_URL>
cd p2
```

Create and activate a virtual environment (recommended):

```bash
python -m venv .venv
```

Linux / macOS:

```bash
source .venv/bin/activate
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install Matplotlib if you want to use the plots or dashboard:

```bash
python -m pip install matplotlib
```

> **Note:** The supplied project archive does not include a `requirements.txt` file. Matplotlib is the only third-party dependency referenced by the visualization code.

## Running the Application

The sender and receiver must run simultaneously in separate terminal windows.

### 1. Start the receiver

In the first terminal:

```bash
python receiver.py
```

The receiver listens on UDP port **9000** by default.

### 2. Start the sender

In a second terminal:

```bash
python sender.py
```

The sender opens an interactive command prompt where transfer commands and configuration options can be entered.

## Sending a File

The general command format is:

```text
send <file> <mode> <loss> <corrupt> <delay_ms> <reorder>
```

| Parameter | Description |
|---|---|
| `file` | Path to the file to transfer |
| `mode` | Transfer mode: `raw`, `stop_and_wait`, `gbn`, or `sr` |
| `loss` | Probability of packet loss, from `0` to `1` |
| `corrupt` | Probability of packet corruption, from `0` to `1` |
| `delay_ms` | Simulated network delay in milliseconds |
| `reorder` | Probability of packet reordering, from `0` to `1` |

For example, transfer `sample.bin` using Go-Back-N with 5% packet loss and 15 ms delay:

```text
send sample.bin gbn 0.05 0 15 0
```

A Selective Repeat example:

```text
send sample.bin sr 0.05 0 20 0
```

Use `0` for an impairment probability or delay when that impairment is not desired.

## Optional Features

### Flow Control

Enable receiver-window-based flow control:

```text
flow on
```

Disable it:

```text
flow off
```

When enabled, the receiver advertises its available buffer space. The sender limits outstanding data according to the receiver's advertised window and its congestion window. A Zero Window Probe is used when the advertised window becomes zero.

### Compare TCP Tahoe and Reno

Run both congestion-control algorithms under the same configured loss and delay conditions:

```text
compare_cc sample.bin 0.03 20
```

The command reports completion time and goodput for each algorithm and generates `tahoe_vs_reno.png`.

### Live Dashboard

Enable the dashboard before starting a transfer:

```text
dashboard on
```

For example:

```text
send sample.bin gbn 0 0 0 0
```

The dashboard visualizes congestion-window (`cwnd`), slow-start threshold (`ssthresh`), and goodput information. The final visualization is saved as `dashboard_final.png`.

Disable the dashboard with:

```text
dashboard off
```

### Plot Transfer History

The interactive sender also provides:

```text
plot
```

### Exit

To stop the interactive sender:

```text
exit
```

Stop the receiver with `Ctrl+C`.

## Output and Integrity Verification

The receiver writes the reconstructed file in its working directory using the following naming pattern:

```text
recv_<original_filename>
```

The transfer metadata includes the expected file size and SHA-256 hash. The receiver uses these values to check that the reconstructed file matches the original.

## Running Tests

Run the included receiver and packet-handling unit tests from the project directory:

```bash
python -m unittest -v test_receiver.py
```

The tests cover packet encoding/decoding and checksum rejection, in-order data handling, duplicate packet handling, cumulative acknowledgments, and the SHA-256 hash of an empty file.

Additional recorded scenarios and output are available in `test_results.txt`.

## Technical Notes

- Data transfer is carried over UDP datagrams.
- The default receiver port is `9000`.
- The sender and receiver need to be active at the same time.
- The maximum segment payload (`MSS`) is defined in `protocol.py`.
- Packet loss, corruption, delay, and reordering are simulated by the channel module; therefore, transfer duration and retransmission counts can vary between runs.
- The included test results represent selected scenarios and do not imply that every possible network-condition combination has been tested.

## Learning Objectives

This project provides practical experience with:

- Reliable data transfer over an unreliable transport.
- Packet framing, checksums, sequence numbers, and acknowledgments.
- Sliding-window protocols and retransmission strategies.
- RTT measurement and adaptive retransmission timers.
- Congestion control and flow control.
- Network behavior under loss, delay, corruption, and reordering.
- Measuring throughput and goodput.
- End-to-end file-integrity verification.

---

**Project:** Computer Networks — Mini-TCP over UDP  
**Language:** Python  
