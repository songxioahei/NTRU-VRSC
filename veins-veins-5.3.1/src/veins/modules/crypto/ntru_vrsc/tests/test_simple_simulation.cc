//
// NTRU-VRSC: 简化的性能仿真
// 只测试核心性能，不做复杂的车辆移动模拟
//

#include "../KMAC256.h"
#include "../AEAD.h"
#include "../CTRUWrapper.h"
#include <iostream>
#include <fstream>
#include <chrono>
#include <vector>
#include <random>
#include <iomanip>

using namespace std;
using namespace std::chrono;
using namespace veins;

// 生成随机数据
vector<uint8_t> random_data(size_t size) {
    static random_device rd;
    static mt19937 gen(rd());
    uniform_int_distribution<> dis(0, 255);
    vector<uint8_t> data(size);
    for (size_t i = 0; i < size; i++) {
        data[i] = dis(gen);
    }
    return data;
}

int main(int argc, char* argv[]) {
    int num_vehicles = 5;
    int num_messages = 100;  // 每车发送消息数

    if (argc > 1) num_vehicles = atoi(argv[1]);
    if (argc > 2) num_messages = atoi(argv[2]);

    cout << "\n========================================" << endl;
    cout << "NTRU-VRSC Simplified Performance Test" << endl;
    cout << "========================================" << endl;
    cout << "\nConfiguration:" << endl;
    cout << "  Vehicles: " << num_vehicles << endl;
    cout << "  Messages per vehicle: " << num_messages << endl;
    cout << "  Total messages: " << (num_vehicles * num_messages) << endl;
    cout << endl;

    // 统计
    int total_sent = 0;
    int total_received = 0;
    int total_verified = 0;
    vector<double> enc_times;
    vector<double> dec_times;
    vector<double> e2e_delays;

    // 为每辆车生成密钥
    cout << "Generating keys for " << num_vehicles << " vehicles..." << endl;
    vector<pair<vector<uint8_t>, vector<uint8_t>>> keypairs;

    auto keygen_start = high_resolution_clock::now();
    for (int i = 0; i < num_vehicles; i++) {
        auto kp = CTRU_KEM::keygen();
        keypairs.push_back(kp);
        if ((i+1) % 10 == 0 || i == num_vehicles-1) {
            cout << "\r  Progress: " << (i+1) << "/" << num_vehicles << flush;
        }
    }
    auto keygen_end = high_resolution_clock::now();
    double keygen_time = duration_cast<milliseconds>(keygen_end - keygen_start).count() / 1000.0;
    cout << " - Done in " << fixed << setprecision(2) << keygen_time << "s" << endl;

    // 模拟消息发送
    cout << "\nSimulating message exchange..." << endl;
    int progress_interval = max(1, (num_vehicles * num_messages) / 20);

    auto sim_start = high_resolution_clock::now();

    for (int v = 0; v < num_vehicles; v++) {
        auto [sender_pk, sender_sk] = keypairs[v];

        for (int m = 0; m < num_messages; m++) {
            // 加密
            auto enc_start = high_resolution_clock::now();

            // 追溯标签
            auto seed = random_data(32);
            uint32_t epoch = m / 60;
            vector<uint8_t> tag_input = {'T', 'A', 'G', (uint8_t)epoch};
            auto trace_tag = KMAC256::compute(seed, tag_input, 32, "TRACE");

            // KEM封装（用发送者自己的公钥演示）
            auto [c_kem, shared_secret] = CTRU_KEM::encaps(sender_pk);

            // AEAD加密
            auto message = random_data(100);
            auto nonce = random_data(12);
            auto c_aead = AEAD::encrypt(shared_secret, nonce, message, trace_tag);

            auto enc_end = high_resolution_clock::now();
            double enc_time = duration_cast<nanoseconds>(enc_end - enc_start).count() / 1e6;
            enc_times.push_back(enc_time);
            total_sent++;

            // 模拟3个邻居接收
            for (int neighbor = 0; neighbor < 3; neighbor++) {
                int receiver_id = (v + neighbor + 1) % num_vehicles;
                auto [receiver_pk, receiver_sk] = keypairs[receiver_id];

                total_received++;

                // 解密
                auto dec_start = high_resolution_clock::now();

                try {
                    auto recovered_ss = CTRU_KEM::decaps(receiver_sk, c_kem);
                    auto recovered_msg = AEAD::decrypt(recovered_ss, nonce, c_aead, trace_tag);

                    auto dec_end = high_resolution_clock::now();
                    double dec_time = duration_cast<nanoseconds>(dec_end - dec_start).count() / 1e6;
                    dec_times.push_back(dec_time);

                    double e2e = enc_time + dec_time + 0.001;  // +1ms网络延迟
                    e2e_delays.push_back(e2e);

                    total_verified++;
                } catch (const exception& e) {
                    // 验证失败
                }
            }

            int count = v * num_messages + m + 1;
            if (count % progress_interval == 0) {
                double progress = (100.0 * count) / (num_vehicles * num_messages);
                cout << "\r  Progress: " << fixed << setprecision(1)
                     << progress << "% (" << count << "/"
                     << (num_vehicles * num_messages) << ")" << flush;
            }
        }
    }

    auto sim_end = high_resolution_clock::now();
    double sim_time = duration_cast<milliseconds>(sim_end - sim_start).count() / 1000.0;

    cout << "\r  Progress: 100.0% - Done in " << fixed << setprecision(2)
         << sim_time << "s" << endl;

    // 计算统计
    double avg_enc = 0, avg_dec = 0, avg_e2e = 0;
    for (double t : enc_times) avg_enc += t;
    for (double t : dec_times) avg_dec += t;
    for (double t : e2e_delays) avg_e2e += t;

    avg_enc /= enc_times.size();
    avg_dec /= dec_times.size();
    avg_e2e /= e2e_delays.size();

    double delivery_rate = (100.0 * total_verified) / total_sent;

    // 输出结果
    cout << "\n========================================" << endl;
    cout << "Results" << endl;
    cout << "========================================" << endl;
    cout << "\nNetwork Statistics:" << endl;
    cout << "  Messages sent: " << total_sent << endl;
    cout << "  Messages received: " << total_received << endl;
    cout << "  Messages verified: " << total_verified << endl;
    cout << "  Delivery rate: " << fixed << setprecision(2) << delivery_rate << "%" << endl;

    cout << "\nPerformance:" << endl;
    cout << "  Avg encryption time: " << fixed << setprecision(6) << avg_enc << " ms" << endl;
    cout << "  Avg decryption time: " << fixed << setprecision(6) << avg_dec << " ms" << endl;
    cout << "  Avg end-to-end delay: " << fixed << setprecision(6) << avg_e2e << " ms" << endl;

    // 保存CSV
    ofstream csv1("simple_simulation_summary.csv");
    csv1 << "metric,value\n";
    csv1 << "num_vehicles," << num_vehicles << "\n";
    csv1 << "messages_per_vehicle," << num_messages << "\n";
    csv1 << "total_sent," << total_sent << "\n";
    csv1 << "total_received," << total_received << "\n";
    csv1 << "total_verified," << total_verified << "\n";
    csv1 << "delivery_rate_percent," << delivery_rate << "\n";
    csv1 << "avg_enc_time_ms," << avg_enc << "\n";
    csv1 << "avg_dec_time_ms," << avg_dec << "\n";
    csv1 << "avg_e2e_delay_ms," << avg_e2e << "\n";
    csv1 << "simulation_time_s," << sim_time << "\n";
    csv1 << "keygen_time_s," << keygen_time << "\n";
    csv1.close();

    ofstream csv2("simple_simulation_performance.csv");
    csv2 << "operation,time_ms\n";
    for (double t : enc_times) {
        csv2 << "encrypt," << t << "\n";
    }
    for (double t : dec_times) {
        csv2 << "decrypt," << t << "\n";
    }
    csv2.close();

    cout << "\n✓ Results saved to:" << endl;
    cout << "  - simple_simulation_summary.csv" << endl;
    cout << "  - simple_simulation_performance.csv" << endl;

    return 0;
}
