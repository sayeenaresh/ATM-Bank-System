In this project, I designed and implemented a prototype ATM and banking system with a focus on security, reliability, and protocol design. The project was completed in two phases: a team-based build phase followed by an individual adversarial analysis phase.

# Overview

In this project, I worked in a team of two to design and implement a simplified ATM/Bank system. The system consists of three core programs:

ATM – handles user interaction and withdrawal requests

Bank – maintains user balances and validates transactions

Init – initializes system state, including user data

The system communicates through a router, which routes messages between the ATM and the bank. During the build phase, the router was a simple message forwarder. Later, it allowed for passive and active attacks on the communication channel.

After implementing the system, I independently analyzed and attempted to attack other teams’ designs to evaluate security guarantees and identify vulnerabilities.

# Communication Model

Stub code was provided for the ATM, bank, and router.

The ATM communicates with the router, and the router communicates with the bank.

The router initially forwards messages unchanged, but later serves as an attack surface for security analysis.

# Withdrawal Protocol Requirements

The protocol designed for ATM withdrawals adheres to the following constraints:

Each user’s ATM card is represented as a file named XXX.card

User authentication requires a 4-digit PIN

User balances are maintained by the bank, not the ATM

Multiple ATMs connecting concurrently are not required

Bank state does not persist across restarts (balances may be stored in memory)

Security considerations were a core part of the protocol design, including authentication, integrity, and trust boundaries between system components.

# Implementation

Most of the implementation effort focused on the ATM, bank, and init programs, with minimal modification to the provided router. The system was developed and tested using the provided virtual machine environment to ensure consistent behavior across components.

Gained hands-on experience with adversarial thinking and attack modeling

Balanced usability, correctness, and security in a constrained environment
