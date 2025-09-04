#include <algorithm>
#include <sstream>
#include <iostream>

#include "domain_matcher.h"
#include "logger.h"

DomainMatcher::DomainMatcher() : wildcard_trie_root_(std::make_unique<TrieNode>()) {}

std::string DomainMatcher::reverse_domain(const std::string& domain) const {
    if (domain.empty()) {
        return "";
    }
    
    // 최종 크기 미리 예약 (도메인 길이와 동일)
    std::string reversed;
    reversed.reserve(domain.length());
    
    // 역방향으로 직접 파싱 (벡터, stringstream 없이)
    size_t end = domain.length();
    while (end > 0) {
        // 현재 end 위치에서 역방향으로 '.' 찾기
        size_t start = domain.rfind('.', end - 1);
        if (start == std::string::npos) {
            start = 0;  // 첫 번째 부분
        } else {
            start++;    // '.' 다음부터
        }
        
        // 결과 문자열에 추가
        if (!reversed.empty()) {
            reversed += '.';
        }
        reversed.append(domain, start, end - start);
        
        // 다음 부분으로 이동
        end = (start > 0) ? start - 1 : 0;
    }
    
    return reversed;
}

void DomainMatcher::insert_wildcard_pattern(const std::string& pattern) {
    // *.example.com -> example.com 추출
    std::string domain_part = pattern;
    if (pattern.substr(0, 2) == "*.") {
        domain_part = pattern.substr(2);
    }
    
    // 도메인 부분을 역순으로 변환 (example.com -> com.example)
    std::string reversed = reverse_domain(domain_part);
    
    // Trie에 삽입
    TrieNode* current = wildcard_trie_root_.get();
    for (char c : reversed) {
        if (current->children.find(c) == current->children.end()) {
            current->children[c] = std::make_unique<TrieNode>();
        }
        current = current->children[c].get();
    }
    
    current->is_wildcard_end = true;
    current->original_pattern = pattern;
}

bool DomainMatcher::match_in_trie(const std::string& reversed_domain) const {
    TrieNode* current = wildcard_trie_root_.get();
    
    for (size_t i = 0; i < reversed_domain.length(); ++i) {
        char c = reversed_domain[i];
        
        // 현재 위치에서 와일드카드 패턴이 끝나는지 확인
        if (current->is_wildcard_end) {
            // *.example.com 패턴의 경우:
            // - reversed_domain이 "com.example.subdomain" 이라면
            // - "com.example" 까지 매칭된 상태에서 is_wildcard_end가 true
            // - 다음 문자가 '.'이면 서브도메인이 있다는 뜻이므로 매칭 성공
            if (i < reversed_domain.length() && reversed_domain[i] == '.') {
                return true;
            }
        }
        
        // 다음 문자로 이동할 수 있는지 확인
        if (current->children.find(c) == current->children.end()) {
            return false;
        }
        
        current = current->children[c].get();
    }
    
    // 문자열 끝에 도달했을 때 와일드카드 패턴이 끝나는지 확인
    return current->is_wildcard_end;
}

void DomainMatcher::add_domain(const std::string& domain_or_pattern) {
    if (domain_or_pattern.empty()) {
        return;
    }
    
    // 와일드카드 패턴인지 확인
    if (domain_or_pattern.find('*') != std::string::npos) {
        // 현재는 prefix 와일드카드 (*.example.com)만 지원
        if (domain_or_pattern.substr(0, 2) == "*.") {
            insert_wildcard_pattern(domain_or_pattern);
        }
        // 다른 형태의 와일드카드는 향후 확장 가능
    } else {
        // 정확한 도메인 매칭
        exact_domains_.insert(domain_or_pattern);
    }
}

void DomainMatcher::add_domains(const std::vector<std::string>& domains) {
    for (const auto& domain : domains) {
        add_domain(domain);
    }
}

void DomainMatcher::add_domains(const std::unordered_set<std::string>& domains) {
    for (const auto& domain : domains) {
        add_domain(domain);
    }
}

bool DomainMatcher::is_match(const std::string& domain) const {
    if (domain.empty()) {
        return false;
    }
    
    // 1. 먼저 정확한 도메인 매칭 확인 (O(1))
    if (exact_domains_.count(domain) > 0) {
        return true;
    }
    
    // 2. 와일드카드 패턴 매칭 확인
    std::string reversed = reverse_domain(domain);
    return match_in_trie(reversed);
}

void DomainMatcher::clear() {
    exact_domains_.clear();
    wildcard_trie_root_ = std::make_unique<TrieNode>();
}

