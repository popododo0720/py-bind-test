#pragma once
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <vector>

/**
 * @brief 도메인 매칭을 위한 효율적인 자료구조
 * 정확한 도메인 매칭과 와일드카드 패턴 매칭을 지원합니다.
 * 
 * 특징:
 * - 정확한 도메인은 unordered_set으로 O(1) 검색
 * - 와일드카드 패턴은 Reverse Trie로 효율적 매칭
 * - 도메인을 역순으로 저장하여 suffix 매칭 최적화 (*.nexon.com -> com.nexon.*)
 */
class DomainMatcher {
private:
    // Trie 노드 구조체
    struct TrieNode {
        std::unordered_map<char, std::unique_ptr<TrieNode>> children;
        bool is_wildcard_end = false;  // 이 노드에서 와일드카드 패턴이 끝나는지
        std::string original_pattern;  // 디버깅/로깅용 원본 패턴
        
        TrieNode() = default;
    };

    // 정확한 도메인 매칭용 (빠른 O(1) 검색)
    std::unordered_set<std::string> exact_domains_;
    
    // 와일드카드 패턴 매칭용 Reverse Trie
    std::unique_ptr<TrieNode> wildcard_trie_root_;
    
    /**
     * @brief 도메인을 역순으로 변환 (example.com -> com.example)
     */
    std::string reverse_domain(const std::string& domain) const;
    
    /**
     * @brief 와일드카드 패턴을 Trie에 삽입
     */
    void insert_wildcard_pattern(const std::string& pattern);
    
    /**
     * @brief Trie에서 도메인 매칭 수행
     */
    bool match_in_trie(const std::string& reversed_domain) const;

public:
    DomainMatcher();
    ~DomainMatcher() = default;
    
    // 복사/이동 생성자 및 대입 연산자
    DomainMatcher(const DomainMatcher& other) = delete;
    DomainMatcher& operator=(const DomainMatcher& other) = delete;
    DomainMatcher(DomainMatcher&& other) noexcept = default;
    DomainMatcher& operator=(DomainMatcher&& other) noexcept = default;
    
    /**
     * @brief 도메인/패턴을 추가
     * @param domain_or_pattern 정확한 도메인 또는 와일드카드 패턴
     */
    void add_domain(const std::string& domain_or_pattern);
    
    /**
     * @brief 여러 도메인/패턴을 한 번에 추가
     */
    void add_domains(const std::vector<std::string>& domains);
    void add_domains(const std::unordered_set<std::string>& domains);
    
    /**
     * @brief 주어진 도메인이 매칭되는지 확인
     * @param domain 확인할 도메인
     * @return 매칭되면 true, 아니면 false
     */
    bool is_match(const std::string& domain) const;
    
    /**
     * @brief 모든 데이터 클리어
     */
    void clear();
};