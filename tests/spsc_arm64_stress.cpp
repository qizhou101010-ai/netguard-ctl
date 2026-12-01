#include "netguard_ctl/spsc_queue.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <thread>

struct TestSlot {
    uint64_t seq;
    uint64_t checksum;
};

int main() {
    constexpr uint64_t kMessages = 500000;
    netguard_ctl::SpscQueue<TestSlot> q(4096);

    const auto t0 = std::chrono::steady_clock::now();

    std::thread producer([&]() {
        for (uint64_t i = 1; i <= kMessages; ++i) {
            TestSlot slot{i, i ^ 0xA5A55A5AF0F00F0FULL};
            while (!q.try_push(slot)) {
                std::this_thread::yield();
            }
        }
    });

    uint64_t expected = 1;
    uint64_t errors = 0;
    while (expected <= kMessages) {
        TestSlot slot{};
        if (q.try_pop(slot)) {
            if (slot.seq != expected || slot.checksum != (expected ^ 0xA5A55A5AF0F00F0FULL)) {
                ++errors;
                break;
            }
            ++expected;
        } else {
            std::this_thread::yield();
        }
    }

    producer.join();
    const double sec =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    const double mmsg_s = (static_cast<double>(kMessages) / sec) / 1e6;

    std::cout << "spsc_arm64_stress: messages=" << kMessages
              << " errors=" << errors
              << " throughput=" << mmsg_s << " Mmsg/s\n";
    return errors == 0 ? 0 : 1;
}
