#include "core.hpp"

namespace {
I integer(std::string_view s) {
    I v = 0;
    auto p = std::from_chars(s.data(), s.data() + s.size(), v);
    check(p.ec == std::errc{} && p.ptr == s.data() + s.size(), "invalid integer");
    return v;
}

std::vector<Arm> parse(const std::string &panel) {
    std::istringstream stream(panel);
    std::string line;
    auto next_line = [&]() {
        if (!std::getline(stream, line)) return false;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        check(line.size() <= 256, "oversized row");
        return true;
    };
    check(next_line() && line == "candidate\twords\tday\ttotal\tknown\tprice\tcash\tndu",
          "TSV header");
    std::set<std::string> seen;
    std::vector<Arm> arms;
    while (next_line()) {
        auto split = line.find('\t');
        auto id = line.substr(0, split);
        check(split == 64 && id.find_first_not_of("0123456789abcdef") == std::string::npos,
              "candidate id");
        if (arms.empty() || id != arms.back().id) {
            check(arms.size() < 64 && seen.insert(id).second, "candidate count or regrouping");
            arms.emplace_back().id = id;
        }
        auto &arm = arms.back();
        std::istringstream fields(line.substr(split + 1));
        std::string field;
        check(std::getline(fields, field, '\t').good(), "missing words");
        I words = integer(field);
        if (arm.rows.empty()) arm.words = words;
        check(words >= 0 && words <= 2379 && words == arm.words, "word count");
        check(arm.rows.size() < 366, "too many days");
        Day row;
        for (I &v : row) {
            check(bool(std::getline(fields, field, '\t')), "missing field");
            v = integer(field);
        }
        check(fields.eof(), "extra field");
        if (arms.size() > 1) {
            const auto &reference = arms.front().rows;
            check(arm.rows.size() < reference.size() &&
                  std::equal(row.begin(), row.begin() + 3, reference[arm.rows.size()].begin()),
                  "days, total and known must pair");
        }
        arm.rows.push_back(row);
    }
    check(!arms.empty(), "no candidates");
    for (auto &arm : arms) check(arm.rows.size() == arms.front().rows.size(), "short panel");
    return arms;
}

void run(int argc, char **argv) {
    bool images = argc == 4 && std::string_view(argv[1]) == "--images";
    check(argc == 1 || images, "usage: wsp19 [--images SOURCE_SHA256 PANEL_SHA256]");
    std::string input;
    char block[8192];
    while (std::cin.read(block, sizeof(block)) || std::cin.gcount()) {
        input.append(block, size_t(std::cin.gcount()));
        check(input.size() <= (8u << 20), "panel size");
    }
    check(std::cin.eof() && !std::cin.bad(), "read error");
    auto panel_sha = digest(input.data(), input.size());
    auto arms = parse(input);
    if (images) {
        check(panel_sha == argv[3], "panel binding");
        struct stat st {};
        check(!fstat(3, &st) && S_ISREG(st.st_mode) && (fcntl(3, F_GETFL) & O_ACCMODE) == O_RDONLY &&
              lseek(3, 0, SEEK_CUR) == 0 && st.st_size == off_t((1 + arms.size()) * image_size),
              "expected read-only image bundle on fd 3");
        auto source = read_image(argv[2]);
        for (auto &arm : arms) preview(arm, source, read_image(arm.id), [](const Bytes &) {});
        char last;
        check(read(3, &last, 1) == 0, "extra image data");
    } else {
        for (auto &arm : arms) review(arm);
    }

    auto winner = choose(arms);
    I total = 0, known = 0;
    for (auto &d : arms.front().rows) {
        total += d[1];
        known += d[2];
    }
    std::ostringstream out;
    out << R"({"schema":"hepta.wsp.joint.v1","deployment_authorized":false,"live_writes":0,)"
        << R"("model_forward_recomputed":false,"panel_sha256":")" << panel_sha
        << R"(","source_sha256":)" << (images ? "\"" + std::string(argv[2]) + "\"" : "null")
        << R"(,"days":)" << arms.front().rows.size() << R"(,"total":)" << total
        << R"(,"known":)" << known << R"(,"offline_pick":)"
        << (winner.empty() ? "null" : "\"" + winner + "\"") << R"(,"reports":[)";
    bool first = true;
    for (auto &arm : arms) {
        out << (first ? "" : ",") << R"({"candidate":")" << arm.id << R"(","words":)" << arm.words
            << R"(,"sum_micro":)" << vector_json(arm.sum)
            << R"(,"delete2_lower_half_micro":)" << vector_json(arm.lower)
            << R"(,"reject_mask":)" << arm.mask << R"(,"inverse_readback":)"
            << (arm.restored ? "true" : "null") << "}";
        first = false;
    }
    std::cout << out.str() << "]}\n";
}
} // namespace

int main(int argc, char **argv) {
    try { run(argc, argv); }
    catch (const std::exception &e) {
        std::cerr << "rejected: " << e.what() << '\n';
        return 2;
    }
    return 0;
}
