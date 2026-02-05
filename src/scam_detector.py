"""
Scam Detection Engine - Pattern matching, NLP classification, and confidence scoring
"""

import re
from enum import Enum
from dataclasses import dataclass
from typing import List, Dict, Tuple
import nltk
from nltk.sentiment import SentimentIntensityAnalyzer
from nltk.tokenize import word_tokenize

# Download required NLTK data (uncomment on first run)
# nltk.download('vader_lexicon')
# nltk.download('punkt')

class ScamType(Enum):
    """Enumeration of scam types"""
    PHISHING_UPI = "phishing_upi"
    PHISHING_BANKING = "phishing_banking"
    PHISHING_CREDENTIALS = "phishing_credentials"
    LOTTERY_SCAM = "lottery_scam"
    ROMANCE_SCAM = "romance_scam"
    INVESTMENT_FRAUD = "investment_fraud"
    TAX_FRAUD = "tax_fraud"
    TECH_SUPPORT_SCAM = "tech_support_scam"
    UNKNOWN = "unknown"

class DetectionStage(Enum):
    """Two-stage detection model"""
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    CONFIRMED_SCAM = "confirmed_scam"

@dataclass
class ScamDetectionResult:
    """Result of scam detection"""
    is_scam: bool
    scam_type: ScamType
    confidence: float
    detection_method: str
    extracted_keywords: List[str]
    explanation: str
    stage: DetectionStage = DetectionStage.CLEAN
    suspicion_factors: List[str] = None
    
    def __post_init__(self):
        if self.suspicion_factors is None:
            self.suspicion_factors = []
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {
            "is_scam": self.is_scam,
            "scam_type": self.scam_type.value,
            "confidence": round(self.confidence, 3),
            "detection_method": self.detection_method,
            "extracted_keywords": self.extracted_keywords,
            "explanation": self.explanation,
            "detection_stage": self.stage.value,
            "suspicion_factors": self.suspicion_factors
        }

class ScamDetectionEngine:
    """Scam Detection Engine using pattern matching and NLP"""
    
    def __init__(self):
        """Initialize detection engine"""
        self.sia = SentimentIntensityAnalyzer()
        self.pattern_database = self._build_pattern_database()
        self.keyword_weights = self._build_keyword_weights()
        
        # Two-stage thresholds
        self.SUSPICION_THRESHOLD = 0.25
        self.CONFIRMATION_THRESHOLD = 0.45
        
        # Track conversation context for multi-message confirmation
        self.conversation_contexts = {}
        
    def _build_pattern_database(self) -> Dict[ScamType, List[Dict]]:
        """Build database of scam patterns"""
        return {
            ScamType.PHISHING_UPI: [
                {
                    "name": "upi_verification",
                    "patterns": [
                        r"verify.*upi|upi.*verify",
                        r"confirm.*upi|upi.*confirm",
                        r"update.*upi|upi.*update",
                        r"@[a-zA-Z0-9._-]+"
                    ],
                    "keywords": ["verify", "upi", "urgent", "confirm"],
                    "weight": 0.8
                },
                {
                    "name": "account_compromise",
                    "patterns": [
                        r"account.*compr|hack|compromis",
                        r"unauthorized.*access",
                        r"suspicious.*activ"
                    ],
                    "keywords": ["account", "compromised", "hacked", "unauthorized"],
                    "weight": 0.7
                }
            ],
            ScamType.PHISHING_BANKING: [
                {
                    "name": "banking_credential_request",
                    "patterns": [
                        r"confirm.*password|password.*confirm",
                        r"verify.*account|account.*verify",
                        r"banking.*details|credentials"
                    ],
                    "keywords": ["password", "username", "credentials", "login"],
                    "weight": 0.85
                },
                {
                    "name": "bank_impersonation",
                    "patterns": [
                        r"from\s+(?:hdfc|icici|axis|sbi|yes|bob)",
                        r"(?:hdfc|icici|axis|sbi|yes|bob).*bank"
                    ],
                    "keywords": ["bank", "security", "fraud", "alert"],
                    "weight": 0.75
                }
            ],
            ScamType.LOTTERY_SCAM: [
                {
                    "name": "lottery_winning",
                    "patterns": [
                        r"won.*lottery|lottery.*won",
                        r"prize.*claim|claim.*prize",
                        r"congratulation|winner"
                    ],
                    "keywords": ["winner", "won", "prize", "congratulations"],
                    "weight": 0.8
                }
            ],
            ScamType.INVESTMENT_FRAUD: [
                {
                    "name": "investment_promise",
                    "patterns": [
                        r"invest.*return|return.*invest",
                        r"guarantee.*profit|profit.*guarantee",
                        r"double.*money|triple.*return"
                    ],
                    "keywords": ["invest", "profit", "return", "guarantee", "double"],
                    "weight": 0.8
                }
            ]
        }
    
    def _build_keyword_weights(self) -> Dict[str, float]:
        """Build keyword weight dictionary"""
        return {
            # High urgency indicators
            "urgent": 0.9,
            "immediately": 0.9,
            "quickly": 0.8,
            "asap": 0.85,
            "emergency": 0.85,
            
            # Verification/confirmation
            "verify": 0.8,
            "confirm": 0.7,
            "validate": 0.75,
            "authenticate": 0.8,
            
            # Threat indicators
            "blocked": 0.85,
            "locked": 0.8,
            "suspended": 0.8,
            "compromised": 0.9,
            "hacked": 0.9,
            "unauthorized": 0.85,
            
            # Authority markers
            "bank": 0.6,
            "security": 0.6,
            "fraud": 0.7,
            "officer": 0.6,
            "official": 0.5,
            
            # Financial terms
            "otp": 0.85,
            "password": 0.8,
            "credentials": 0.8,
            "account": 0.6,
            "balance": 0.5,
        }
    
    def detect(self, message: str, conversation_history: List[str] = None, conversation_id: str = None) -> ScamDetectionResult:
        """
        Two-stage scam detection:
        Stage 1 (Suspicion): 0.25-0.45 confidence - flag but don't engage agent
        Stage 2 (Confirmation): >0.45 confidence + context - full agent takeover
        
        Args:
            message: Raw message text
            conversation_history: Previous messages in conversation (optional)
            conversation_id: ID for multi-turn context tracking
            
        Returns:
            ScamDetectionResult object
        """
        message_lower = message.lower()
        
        # Calculate base scores
        pattern_score, matched_patterns = self._calculate_pattern_score(message_lower)
        nlp_score = self._calculate_nlp_score(message)
        keyword_score, matched_keywords = self._calculate_keyword_score(message_lower)
        
        # Base combined score
        base_score = (pattern_score * 0.5 + nlp_score * 0.3 + keyword_score * 0.2)
        
        # Apply multi-turn confirmation boost
        confirmation_boost = self._calculate_confirmation_boost(
            message_lower, conversation_history, conversation_id, matched_patterns
        )
        
        combined_score = min(base_score + confirmation_boost, 1.0)
        
        # Determine detection stage
        stage = self._determine_detection_stage(combined_score, confirmation_boost)
        
        # Determine scam type
        scam_type = self._classify_scam_type(message_lower, matched_patterns)
        
        # Build suspicion factors
        suspicion_factors = self._build_suspicion_factors(
            matched_patterns, matched_keywords, confirmation_boost
        )
        
        # Is it a confirmed scam?
        is_scam = stage == DetectionStage.CONFIRMED_SCAM
        
        # Build explanation
        explanation = self._build_explanation(
            matched_patterns, matched_keywords, combined_score, stage
        )
        
        return ScamDetectionResult(
            is_scam=is_scam,
            scam_type=scam_type,
            confidence=combined_score,
            detection_method="two_stage_pattern_nlp_context",
            extracted_keywords=matched_keywords,
            explanation=explanation,
            stage=stage,
            suspicion_factors=suspicion_factors
        )
    
    def _calculate_pattern_score(self, message: str) -> Tuple[float, List[str]]:
        """Calculate pattern matching score"""
        matches = []
        total_weight = 0
        matched_count = 0
        
        for scam_type, patterns in self.pattern_database.items():
            for pattern_group in patterns:
                for pattern in pattern_group["patterns"]:
                    if re.search(pattern, message, re.IGNORECASE):
                        matches.append(pattern_group["name"])
                        total_weight += pattern_group["weight"]
                        matched_count += 1
        
        # Normalize score: more matches = higher confidence
        if matched_count == 0:
            return 0.0, []
        
        # Cap at 1.0 and apply diminishing returns
        score = min(matched_count * 0.3, 1.0)
        return score, matches
    
    def _calculate_nlp_score(self, message: str) -> float:
        """Calculate NLP-based score"""
        try:
            # Sentiment analysis - scams often use negative/urgent sentiment
            sentiment = self.sia.polarity_scores(message)
            
            # High negative compound score = concern/threat language
            negative_score = max(0, -sentiment['compound']) * 0.7  # Compound ranges -1 to 1
            
            # Check for imperative/command language (common in scams)
            words = word_tokenize(message.lower())
            imperatives = 0
            for word in words:
                if word.endswith('!') or word.endswith('?'):
                    imperatives += 1
            
            imperative_score = min(imperatives / max(len(words), 1), 1.0) * 0.5
            
            # Urgency language detection
            urgency_keywords = ["must", "should", "need to", "have to", "immediately"]
            urgency_count = sum(1 for keyword in urgency_keywords if keyword in message.lower())
            urgency_score = min(urgency_count / 5, 1.0) * 0.6
            
            combined_nlp = (negative_score * 0.4 + imperative_score * 0.3 + urgency_score * 0.3)
            return min(combined_nlp, 1.0)
        except Exception as e:
            print(f"NLP error: {e}")
            return 0.0
    
    def _calculate_keyword_score(self, message: str) -> Tuple[float, List[str]]:
        """Calculate keyword-based score"""
        matched_keywords = []
        total_weight = 0
        
        for keyword, weight in self.keyword_weights.items():
            if re.search(r'\b' + keyword + r'\b', message, re.IGNORECASE):
                matched_keywords.append(keyword)
                total_weight += weight
        
        if len(matched_keywords) == 0:
            return 0.0, []
        
        # Average weight of matched keywords
        avg_weight = total_weight / len(matched_keywords)
        return avg_weight, matched_keywords
    
    def _classify_scam_type(self, message: str, matched_patterns: List[str]) -> ScamType:
        """Classify scam type based on patterns"""
        if not matched_patterns:
            return ScamType.UNKNOWN
        
        # Simple classification based on matched patterns
        message_lower = message.lower()
        
        if any(pat in matched_patterns for pat in ["upi_verification", "account_compromise"]):
            if "@" in message_lower:
                return ScamType.PHISHING_UPI
            return ScamType.PHISHING_BANKING
        
        if any(pat in matched_patterns for pat in ["banking_credential_request", "bank_impersonation"]):
            return ScamType.PHISHING_BANKING
        
        if any(pat in matched_patterns for pat in ["lottery_winning"]):
            return ScamType.LOTTERY_SCAM
        
        if any(pat in matched_patterns for pat in ["investment_promise"]):
            return ScamType.INVESTMENT_FRAUD
        
        return ScamType.UNKNOWN
    
    def _calculate_confirmation_boost(self, message: str, history: List[str],
                                     conversation_id: str, patterns: List[str]) -> float:
        """Calculate confidence boost from multi-turn context"""
        boost = 0.0
        
        if not history or len(history) < 2:
            return 0.0
        
        # Track repeated patterns across messages
        if conversation_id:
            if conversation_id not in self.conversation_contexts:
                self.conversation_contexts[conversation_id] = {
                    "pattern_count": {},
                    "keyword_accumulator": set(),
                    "message_count": 0
                }
            
            context = self.conversation_contexts[conversation_id]
            context["message_count"] += 1
            
            # Accumulate patterns
            for pattern in patterns:
                context["pattern_count"][pattern] = context["pattern_count"].get(pattern, 0) + 1
            
            # Boost for repeated patterns (scripted behavior)
            repeated_patterns = sum(1 for c in context["pattern_count"].values() if c > 1)
            if repeated_patterns > 0:
                boost += repeated_patterns * 0.08
            
            # Boost for escalation (urgency increasing over turns)
            urgency_keywords = ["urgent", "immediately", "now", "quickly", "asap"]
            current_urgency = sum(1 for kw in urgency_keywords if kw in message)
            if current_urgency > 0 and context["message_count"] > 2:
                boost += 0.1
        
        # Cross-message pattern consistency
        if history:
            # Check if current message continues scam script
            script_continuation = self._detect_script_continuation(message, history)
            if script_continuation:
                boost += 0.15
        
        return min(boost, 0.3)  # Cap boost at 0.3
    
    def _detect_script_continuation(self, current: str, history: List[str]) -> bool:
        """Detect if current message continues a scripted scam pattern"""
        # Common scam script progressions
        script_sequences = [
            ["account", "verify", "click"],
            ["security", "update", "link"],
            ["won", "claim", "details"],
            ["blocked", "urgent", "confirm"]
        ]
        
        for sequence in script_sequences:
            # Check if sequence appears across messages
            found_count = 0
            for keyword in sequence:
                if any(keyword in msg.lower() for msg in history + [current]):
                    found_count += 1
            
            if found_count >= len(sequence):
                return True
        
        return False
    
    def _determine_detection_stage(self, score: float, boost: float) -> DetectionStage:
        """Determine detection stage based on score and context"""
        if score < self.SUSPICION_THRESHOLD:
            return DetectionStage.CLEAN
        elif score < self.CONFIRMATION_THRESHOLD:
            return DetectionStage.SUSPICIOUS
        else:
            return DetectionStage.CONFIRMED_SCAM
    
    def _build_suspicion_factors(self, patterns: List[str], keywords: List[str],
                                boost: float) -> List[str]:
        """Build list of suspicion factors"""
        factors = []
        
        if patterns:
            factors.append(f"pattern_match: {len(set(patterns))} patterns")
        
        if keywords:
            high_risk = [kw for kw in keywords if kw in ["urgent", "blocked", "verify", "otp"]]
            if high_risk:
                factors.append(f"high_risk_keywords: {', '.join(high_risk[:3])}")
        
        if boost > 0.1:
            factors.append(f"context_boost: +{boost:.2f} from multi-turn analysis")
        
        return factors
    
    def _build_explanation(self, patterns: List[str], keywords: List[str], 
                          score: float, stage: DetectionStage) -> str:
        """Build human-readable explanation"""
        explanation_parts = []
        
        explanation_parts.append(f"Stage: {stage.value}")
        
        if patterns:
            explanation_parts.append(f"Matched patterns: {', '.join(set(patterns[:3]))}")
        
        if keywords:
            explanation_parts.append(f"Keywords: {', '.join(keywords[:3])}")
        
        explanation_parts.append(f"Confidence: {score:.1%}")
        
        return "; ".join(explanation_parts)
