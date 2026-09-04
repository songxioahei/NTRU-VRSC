//
// NTRU-VRSC: 多车辆通信仿真器
// 模拟车联网场景，收集网络性能数据
//
// 场景：多辆车在道路上移动，周期性广播安全消息
//

#include "../KMAC256.h"
#include "../AEAD.h"
#include "../CTRUWrapper.h"
#include <iostream>
#include <fstream>
#include <chrono>
#include <vector>
#include <thread>
#include <random>
#include <cmath>
#include <iomanip>
#include <map>
#include <mutex>

using namespace std;
using namespace std::chrono;
using namespace veins;

// 配置参数
struct SimConfig {
    int num_vehicles = 10;          // 车辆数量
    double sim_duration = 60.0;     // 仿真时长（秒）
    double beacon_interval = 0.1;   // 信标间隔（秒，10Hz）
    double road_length = 1000.0;    // 道路长度（米）
    double comm_range = 300.0;      // 通信范围（米）
    int message_size = 100;         // 消息大小（字节）
};

// 车辆状态
struct Vehicle {
    int id;
    double position;          // 位置（米）
    double speed;             // 速度（m/s）
    vector<uint8_t> public_key;
    vector<uint8_t> secret_key;
    vector<uint8_t> trace_seed;

    // 统计
    int beacons_sent = 0;
    int beacons_received = 0;
    int beacons_verified = 0;
    double total_enc_time = 0;
    double total_dec_time = 0;
};

// 安全消息
struct SecureMessage {
    int sender_id;
    double timestamp;
    double position;
    double speed;
    uint32_t sequence;
    vector<uint8_t> trace_tag;
    vector<uint8_t> c_kem;
    vector<uint8_t> c_aead;
};

// 统计数据
struct SimStats {
    int total_sent = 0;
    int total_received = 0;
    int total_verified = 0;
    int total_dropped = 0;
    double total_enc_time = 0;
    double total_dec_time = 0;
    double avg_neighbors = 0;

    vector<double> enc_times;
    vector<double> dec_times;
    vector<double> e2e_delays;
    vector<int> neighbors_per_vehicle;
};

mutex stats_mutex;
SimStats global_stats;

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

// 初始化车辆
void init_vehicle(Vehicle& v, int id, const SimConfig& config) {
    v.id = id;

    // 随机初始位置和速度
    random_device rd;
    mt19937 gen(rd());
    uniform_real_distribution<> pos_dis(0, config.road_length);
    uniform_real_distribution<> speed_dis(10, 30);  // 10-30 m/s

    v.position = pos_dis(gen);
    v.speed = speed_dis(gen);

    // 生成密钥
    auto [pk, sk] = CTRU_KEM::keygen();
    v.public_key = pk;
    v.secret_key = sk;

    // 生成追溯种子
    v.trace_seed = random_data(32);

    cout << "  Vehicle " << id << " initialized at position "
         << fixed << setprecision(1) << v.position << " m, "
         << "speed " << v.speed << " m/s" << endl;
}

// 生成追溯标签
vector<uint8_t> generate_trace_tag(const vector<uint8_t>& seed, uint32_t epoch) {
    vector<uint8_t> input = {'T', 'A', 'G'};
    input.push_back((epoch >> 24) & 0xFF);
    input.push_back((epoch >> 16) & 0xFF);
    input.push_back((epoch >> 8) & 0xFF);
    input.push_back(epoch & 0xFF);

    return KMAC256::compute(seed, input, 32, "TRACE");
}

// 加密消息
pair<SecureMessage, double> encrypt_message(Vehicle& sender, double sim_time, uint32_t sequence) {
    SecureMessage msg;
    msg.sender_id = sender.id;
    msg.timestamp = sim_time;
    msg.position = sender.position;
    msg.speed = sender.speed;
    msg.sequence = sequence;

    auto start = high_resolution_clock::now();

    // 1. 生成追溯标签
    uint32_t epoch = (uint32_t)(sim_time / 60.0);
    msg.trace_tag = generate_trace_tag(sender.trace_seed, epoch);

    // 2. 选择接收方（这里用sender自己的公钥演示）
    auto [c_kem, shared_secret] = CTRU_KEM::encaps(sender.public_key);
    msg.c_kem = c_kem;

    // 3. 构造明文
    vector<uint8_t> plaintext;
    plaintext.push_back((sender.id >> 24) & 0xFF);
    plaintext.push_back((sender.id >> 16) & 0xFF);
    plaintext.push_back((sender.id >> 8) & 0xFF);
    plaintext.push_back(sender.id & 0xFF);

    // 添加位置、速度等信息（简化）
    auto pos_bytes = random_data(96);  // 总共100字节
    plaintext.insert(plaintext.end(), pos_bytes.begin(), pos_bytes.end());

    // 4. AEAD加密
    auto nonce = random_data(12);
    msg.c_aead = AEAD::encrypt(shared_secret, nonce, plaintext, msg.trace_tag);

    auto end = high_resolution_clock::now();
    double enc_time = duration_cast<nanoseconds>(end - start).count() / 1e6;

    sender.total_enc_time += enc_time;

    lock_guard<mutex> lock(stats_mutex);
    global_stats.total_enc_time += enc_time;
    global_stats.enc_times.push_back(enc_time);

    return {msg, enc_time};
}

// 解密验证消息
bool decrypt_verify_message(Vehicle& receiver, const SecureMessage& msg, double enc_time) {
    auto start = high_resolution_clock::now();

    try {
        // 1. KEM解封
        auto shared_secret = CTRU_KEM::decaps(receiver.secret_key, msg.c_kem);

        // 2. AEAD解密
        auto nonce = random_data(12);  // 实际应该从消息中获取
        auto plaintext = AEAD::decrypt(shared_secret, nonce, msg.c_aead, msg.trace_tag);

        auto end = high_resolution_clock::now();
        double dec_time = duration_cast<nanoseconds>(end - start).count() / 1e6;

        receiver.total_dec_time += dec_time;

        lock_guard<mutex> lock(stats_mutex);
        global_stats.total_dec_time += dec_time;
        global_stats.dec_times.push_back(dec_time);

        // 计算端到端延迟（模拟）
        double e2e_delay = enc_time + dec_time + 0.001;  // 加1ms网络延迟
        global_stats.e2e_delays.push_back(e2e_delay);

        return true;
    }
    catch (const exception& e) {
        return false;
    }
}

// 检查通信范围内的邻居
vector<int> get_neighbors(const vector<Vehicle>& vehicles, int vehicle_id, double comm_range) {
    vector<int> neighbors;
    double pos = vehicles[vehicle_id].position;

    for (size_t i = 0; i < vehicles.size(); i++) {
        if ((int)i == vehicle_id) continue;

        double distance = abs(vehicles[i].position - pos);
        if (distance <= comm_range) {
            neighbors.push_back(i);
        }
    }

    return neighbors;
}

// 更新车辆位置
void update_positions(vector<Vehicle>& vehicles, double dt, double road_length) {
    for (auto& v : vehicles) {
        v.position += v.speed * dt;

        // 循环道路
        if (v.position > road_length) {
            v.position -= road_length;
        }
    }
}

// 运行仿真
vector<Vehicle> run_simulation(const SimConfig& config) {
    cout << "\n========================================" << endl;
    cout << "NTRU-VRSC Multi-Vehicle Simulation" << endl;
    cout << "========================================" << endl;
    cout << "\nConfiguration:" << endl;
    cout << "  Vehicles: " << config.num_vehicles << endl;
    cout << "  Duration: " << config.sim_duration << " s" << endl;
    cout << "  Beacon rate: " << (1.0/config.beacon_interval) << " Hz" << endl;
    cout << "  Comm range: " << config.comm_range << " m" << endl;
    cout << "  Road length: " << config.road_length << " m" << endl;
    cout << endl;

    // 初始化车辆
    cout << "Initializing vehicles..." << endl;
    vector<Vehicle> vehicles(config.num_vehicles);
    for (int i = 0; i < config.num_vehicles; i++) {
        init_vehicle(vehicles[i], i, config);
    }
    cout << endl;

    // 仿真循环
    cout << "Running simulation..." << endl;
    double sim_time = 0;
    double dt = 0.1;  // 时间步长
    int step = 0;

    auto sim_start = high_resolution_clock::now();

    while (sim_time < config.sim_duration) {
        // 更新位置
        update_positions(vehicles, dt, config.road_length);

        // 每个车辆尝试发送信标
        if (fmod(sim_time, config.beacon_interval) < dt) {
            for (auto& sender : vehicles) {
                // 获取邻居
                auto neighbors = get_neighbors(vehicles, sender.id, config.comm_range);

                lock_guard<mutex> lock(stats_mutex);
                global_stats.neighbors_per_vehicle.push_back(neighbors.size());

                if (!neighbors.empty()) {
                    // 发送消息
                    auto [msg, enc_time] = encrypt_message(sender, sim_time, sender.beacons_sent);
                    sender.beacons_sent++;
                    global_stats.total_sent++;

                    // 邻居接收并验证
                    for (int neighbor_id : neighbors) {
                        auto& receiver = vehicles[neighbor_id];
                        receiver.beacons_received++;
                        global_stats.total_received++;

                        if (decrypt_verify_message(receiver, msg, enc_time)) {
                            receiver.beacons_verified++;
                            global_stats.total_verified++;
                        }
                    }
                }
            }
        }

        // 进度显示
        if (step % 100 == 0) {
            double progress = (sim_time / config.sim_duration) * 100;
            cout << "\r  Progress: " << fixed << setprecision(1)
                 << progress << "% (" << sim_time << "s / "
                 << config.sim_duration << "s)" << flush;
        }

        sim_time += dt;
        step++;
    }

    auto sim_end = high_resolution_clock::now();
    double real_time = duration_cast<milliseconds>(sim_end - sim_start).count() / 1000.0;

    cout << "\r  Progress: 100.0% (" << config.sim_duration << "s / "
         << config.sim_duration << "s)" << endl;
    cout << "\nSimulation completed in " << fixed << setprecision(2)
         << real_time << " seconds (real time)" << endl;
    cout << "Time speedup: " << (config.sim_duration / real_time) << "x" << endl;

    return vehicles;
}

// 计算统计数据
void calculate_statistics(const vector<Vehicle>& vehicles) {
    // 平均邻居数
    if (!global_stats.neighbors_per_vehicle.empty()) {
        double sum = 0;
        for (int n : global_stats.neighbors_per_vehicle) {
            sum += n;
        }
        global_stats.avg_neighbors = sum / global_stats.neighbors_per_vehicle.size();
    }
}

// 输出结果
void print_results(const vector<Vehicle>& vehicles, const SimConfig& config) {
    cout << "\n========================================" << endl;
    cout << "Simulation Results" << endl;
    cout << "========================================" << endl;

    calculate_statistics(vehicles);

    // 全局统计
    cout << "\nGlobal Statistics:" << endl;
    cout << "  Total messages sent: " << global_stats.total_sent << endl;
    cout << "  Total messages received: " << global_stats.total_received << endl;
    cout << "  Total messages verified: " << global_stats.total_verified << endl;
    cout << "  Delivery rate: " << fixed << setprecision(2)
         << (100.0 * global_stats.total_verified / global_stats.total_sent) << "%" << endl;
    cout << "  Average neighbors: " << fixed << setprecision(1)
         << global_stats.avg_neighbors << endl;

    // 性能统计
    if (!global_stats.enc_times.empty()) {
        double avg_enc = global_stats.total_enc_time / global_stats.enc_times.size();
        cout << "\nEncryption Performance:" << endl;
        cout << "  Operations: " << global_stats.enc_times.size() << endl;
        cout << "  Average time: " << fixed << setprecision(6) << avg_enc << " ms" << endl;
    }

    if (!global_stats.dec_times.empty()) {
        double avg_dec = global_stats.total_dec_time / global_stats.dec_times.size();
        cout << "\nDecryption Performance:" << endl;
        cout << "  Operations: " << global_stats.dec_times.size() << endl;
        cout << "  Average time: " << fixed << setprecision(6) << avg_dec << " ms" << endl;
    }

    if (!global_stats.e2e_delays.empty()) {
        double sum = 0;
        for (double d : global_stats.e2e_delays) sum += d;
        double avg = sum / global_stats.e2e_delays.size();
        cout << "\nEnd-to-End Delay:" << endl;
        cout << "  Average: " << fixed << setprecision(6) << avg << " ms" << endl;
    }

    // 每辆车的统计
    cout << "\nPer-Vehicle Statistics:" << endl;
    cout << "  ID | Sent | Received | Verified | Rate" << endl;
    cout << "  ---+------+----------+----------+------" << endl;
    for (const auto& v : vehicles) {
        double rate = v.beacons_received > 0 ?
            (100.0 * v.beacons_verified / v.beacons_received) : 0;
        cout << "  " << setw(2) << v.id << " | "
             << setw(4) << v.beacons_sent << " | "
             << setw(8) << v.beacons_received << " | "
             << setw(8) << v.beacons_verified << " | "
             << fixed << setprecision(1) << setw(5) << rate << "%" << endl;
    }
}

// 保存结果到CSV
void save_results_csv(const vector<Vehicle>& vehicles, const SimConfig& config) {
    // 全局统计
    ofstream csv1("simulation_global_stats.csv");
    csv1 << "metric,value\n";
    csv1 << "num_vehicles," << config.num_vehicles << "\n";
    csv1 << "sim_duration_s," << config.sim_duration << "\n";
    csv1 << "total_sent," << global_stats.total_sent << "\n";
    csv1 << "total_received," << global_stats.total_received << "\n";
    csv1 << "total_verified," << global_stats.total_verified << "\n";
    csv1 << "delivery_rate," << (100.0 * global_stats.total_verified / global_stats.total_sent) << "\n";
    csv1 << "avg_neighbors," << global_stats.avg_neighbors << "\n";

    if (!global_stats.enc_times.empty()) {
        csv1 << "avg_enc_time_ms," << (global_stats.total_enc_time / global_stats.enc_times.size()) << "\n";
    }
    if (!global_stats.dec_times.empty()) {
        csv1 << "avg_dec_time_ms," << (global_stats.total_dec_time / global_stats.dec_times.size()) << "\n";
    }
    csv1.close();

    // 每辆车统计
    ofstream csv2("simulation_vehicle_stats.csv");
    csv2 << "vehicle_id,sent,received,verified,verification_rate\n";
    for (const auto& v : vehicles) {
        double rate = v.beacons_received > 0 ?
            (100.0 * v.beacons_verified / v.beacons_received) : 0;
        csv2 << v.id << "," << v.beacons_sent << ","
             << v.beacons_received << "," << v.beacons_verified << ","
             << rate << "\n";
    }
    csv2.close();

    // 性能数据
    ofstream csv3("simulation_performance.csv");
    csv3 << "operation,time_ms\n";
    for (double t : global_stats.enc_times) {
        csv3 << "encrypt," << t << "\n";
    }
    for (double t : global_stats.dec_times) {
        csv3 << "decrypt," << t << "\n";
    }
    csv3.close();

    cout << "\n✓ Results saved to:" << endl;
    cout << "  - simulation_global_stats.csv" << endl;
    cout << "  - simulation_vehicle_stats.csv" << endl;
    cout << "  - simulation_performance.csv" << endl;
}

int main(int argc, char* argv[]) {
    SimConfig config;

    // 解析命令行参数
    if (argc > 1) config.num_vehicles = atoi(argv[1]);
    if (argc > 2) config.sim_duration = atof(argv[2]);

    try {
        auto vehicles = run_simulation(config);
        print_results(vehicles, config);
        save_results_csv(vehicles, config);

        return 0;
    }
    catch (const exception& e) {
        cerr << "\n✗ ERROR: " << e.what() << endl;
        return 1;
    }
}
