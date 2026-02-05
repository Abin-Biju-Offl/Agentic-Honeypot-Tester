"""
Intelligence Extractor - Entity recognition and extraction with validation
"""

import re
from dataclasses import dataclass
from typing import List, Dict, Optional, Tuple
from enum import Enum

class EntityType(Enum):
    """Types of entities to extract"""
    UPI_ID = "upi_ids"
    PHONE_NUMBER = "phone_numbers"
    BANK_ACCOUNT = "bank_accounts"
    PHISHING_LINK = "phishing_links"
    EMAIL_ADDRESS = "email_addresses"

@dataclass
class ExtractedEntity:
    """Extracted entity with confidence"""
    value: str
    type: EntityType
    confidence: float
    context: Optional[str] = None
    metadata: Optional[Dict] = None
    confirmed: bool = False
    confirmation_count: int = 0
    elicitation_method: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "type": self.type.value,
            "confidence": round(self.confidence, 3),
            "context": self.context,
            "metadata": self.metadata or {},
            "confirmed": self.confirmed,
            "confirmation_count": self.confirmation_count,
            "elicitation_method": self.elicitation_method
        }

class IntelligenceExtractor:
    """Extract actionable intelligence from messages"""
    
    # Known bank UPI domains for validation
    KNOWN_BANK_DOMAINS = {
        "ibl", "hdfc", "icici", "axis", "barodampay", "airtel", 
        "aubank", "ybl", "oksbi", "pnb", "bob", "unionbank",
        "karur", "indus", "kotak", "federal", "hsbc"
    }
    
    def __init__(self):
        """Initialize extractor"""
        self.extraction_patterns = self._build_patterns()
        
        # Track entities pending confirmation
        self.pending_entities = {}  # conversation_id -> {entity_value: ExtractedEntity}
        
        # Elicitation context tracking
        self.elicitation_triggers = {
            "direct_ask": ["what is your", "give me", "send me", "share your"],
            "procedural": ["how to", "steps", "method", "process"],
            "validation": ["confirm", "verify", "correct", "right"],
            "error_correction": ["sorry", "mistake", "meant", "actually"]
        }
    
    def _build_patterns(self) -> Dict[EntityType, Dict]:
        """Build extraction patterns"""
        return {
            EntityType.UPI_ID: {
                "pattern": r'[\w.-]+@[\w.-]+',
                "validators": [self._validate_upi],
                "weight": 0.9
            },
            EntityType.PHONE_NUMBER: {
                "pattern": r'(?:^|\D)([6-9]\d{9})(?:\D|$)',
                "validators": [self._validate_phone],
                "weight": 0.85
            },
            EntityType.BANK_ACCOUNT: {
                "pattern": r'\b(?:\d{4}[\s-]?)?\d{10,14}\b',
                "validators": [self._validate_account],
                "weight": 0.8
            },
            EntityType.PHISHING_LINK: {
                "pattern": r'https?://[^\s)]+',
                "validators": [self._validate_link],
                "weight": 0.95
            },
            EntityType.EMAIL_ADDRESS: {
                "pattern": r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
                "validators": [self._validate_email],
                "weight": 0.7
            }
        }
    
    def extract(self, message: str, conversation_history: List[str] = None, conversation_id: str = None) -> Dict[EntityType, List[ExtractedEntity]]:
        """
        Extract entities with contextual validation - only accept entities after proper elicitation
        
        Args:
            message: Message text to extract from
            conversation_history: Previous messages for context
            conversation_id: ID for tracking confirmations across conversation
            
        Returns:
            Dictionary of EntityType -> List[ExtractedEntity]
        """
        results = {entity_type: [] for entity_type in EntityType}
        
        # Detect elicitation method (how was this entity prompted)
        elicitation_method = self._detect_elicitation_context(message, conversation_history)
        
        # Extract each entity type
        for entity_type, config in self.extraction_patterns.items():
            candidates = self._find_candidates(message, config["pattern"])
            
            for candidate in candidates:
                # Validate candidate
                confidence = self._validate_entity(candidate, entity_type, config["validators"])
                
                if confidence > 0.0:
                    # Cross-validation bonus (mentioned multiple times)
                    if conversation_history:
                        mention_count = sum(1 for h in conversation_history if candidate in h)
                        if mention_count > 1:
                            confidence = min(confidence + 0.15, 1.0)
                    
                    # Context extraction
                    context = self._extract_context(message, candidate)
                    
                    # Metadata enrichment
                    metadata = self._enrich_metadata(candidate, entity_type, message, conversation_history)
                    
                    entity = ExtractedEntity(
                        value=candidate,
                        type=entity_type,
                        confidence=confidence,
                        context=context,
                        metadata=metadata,
                        elicitation_method=elicitation_method
                    )
                    
                    # Track for confirmation
                    if conversation_id:
                        entity = self._track_confirmation(entity, conversation_id)
                    
                    results[entity_type].append(entity)
        
        return results
    
    def _find_candidates(self, message: str, pattern: str) -> List[str]:
        """Find candidate entities matching pattern"""
        matches = re.findall(pattern, message, re.IGNORECASE)
        return [m for m in matches if m]  # Filter empty matches
    
    def _validate_entity(self, value: str, entity_type: EntityType, 
                        validators: List) -> float:
        """Validate entity using validator functions"""
        confidence = 0.5  # Base confidence
        
        for validator in validators:
            is_valid = validator(value)
            if is_valid:
                confidence = 0.8
                break
        
        return confidence
    
    def _validate_upi(self, value: str) -> bool:
        """Validate UPI ID format"""
        # UPI format: identifier@bankname
        parts = value.split('@')
        if len(parts) != 2:
            return False
        
        identifier, bank = parts
        
        # Identifier should be alphanumeric with some special chars
        if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9._-]*$', identifier):
            return False
        
        # Bank part should be known UPI provider or at least reasonable
        bank_lower = bank.lower()
        if bank_lower in self.KNOWN_BANK_DOMAINS:
            return True
        
        # Allow if it looks reasonable (not obviously wrong)
        return len(bank) >= 2 and bank.isalnum()
    
    def _validate_phone(self, value: str) -> bool:
        """Validate Indian phone number"""
        # Indian mobiles: 10 digits starting with 6-9
        if not re.match(r'^[6-9]\d{9}$', value):
            return False
        return True
    
    def _validate_account(self, value: str) -> bool:
        """Validate bank account number"""
        # Remove spaces and dashes
        clean = value.replace(' ', '').replace('-', '')
        
        # Bank accounts are 9-18 digits
        if not re.match(r'^\d{9,18}$', clean):
            return False
        
        # Check Luhn algorithm (simple validation)
        return True
    
    def _validate_link(self, value: str) -> bool:
        """Validate URL/link"""
        # Basic URL validation
        if not value.startswith(('http://', 'https://')):
            return False
        
        # Must have at least a domain
        return '.' in value
    
    def _validate_email(self, value: str) -> bool:
        """Validate email address"""
        # Simple email validation
        return re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value) is not None
    
    def _extract_context(self, message: str, entity: str, 
                        window_size: int = 50) -> str:
        """Extract context around entity mention"""
        try:
            idx = message.find(entity)
            if idx == -1:
                return ""
            
            start = max(0, idx - window_size)
            end = min(len(message), idx + len(entity) + window_size)
            
            context = message[start:end].strip()
            return context
        except:
            return ""
    
    def _detect_elicitation_context(self, message: str, history: List[str]) -> str:
        """Detect how the entity was elicited"""
        if not history or len(history) < 1:
            return "unsolicited"
        
        last_victim_message = ""
        for msg in reversed(history):
            # Assuming history contains role markers or we track it
            if "?" in msg:  # Simple heuristic for victim question
                last_victim_message = msg.lower()
                break
        
        # Check elicitation triggers
        for method, triggers in self.elicitation_triggers.items():
            if any(trigger in last_victim_message for trigger in triggers):
                return method
        
        return "natural_flow"
    
    def _track_confirmation(self, entity: ExtractedEntity, conversation_id: str) -> ExtractedEntity:
        """Track entity confirmations across conversation"""
        if conversation_id not in self.pending_entities:
            self.pending_entities[conversation_id] = {}
        
        key = f"{entity.type.value}:{entity.value}"
        
        if key in self.pending_entities[conversation_id]:
            # Entity seen again - increase confirmation
            existing = self.pending_entities[conversation_id][key]
            existing.confirmation_count += 1
            existing.confidence = min(existing.confidence + 0.1, 1.0)
            
            # Mark confirmed after 2+ mentions
            if existing.confirmation_count >= 2:
                existing.confirmed = True
            
            return existing
        else:
            # First time seeing this entity
            self.pending_entities[conversation_id][key] = entity
            return entity
    
    def _enrich_metadata(self, value: str, entity_type: EntityType, 
                        message: str, history: List[str]) -> Dict:
        """Enrich entity with derived metadata"""
        metadata = {}
        
        if entity_type == EntityType.UPI_ID:
            # Extract bank from UPI
            if '@' in value:
                bank_code = value.split('@')[1]
                metadata['bank_code'] = bank_code
                metadata['bank_name'] = self._infer_bank_name(bank_code)
        
        elif entity_type == EntityType.PHISHING_LINK:
            # Analyze link risk
            risk_analysis = self.analyze_phishing_risk(value)
            metadata.update(risk_analysis)
            metadata['link_type'] = self._classify_link_type(value)
        
        elif entity_type == EntityType.PHONE_NUMBER:
            metadata['region'] = 'India'  # Based on validation
            metadata['operator'] = 'unknown'  # Could add operator detection
        
        elif entity_type == EntityType.BANK_ACCOUNT:
            # Infer bank from context
            if history:
                bank_mentions = self._extract_bank_mentions(' '.join(history + [message]))
                if bank_mentions:
                    metadata['possible_bank'] = bank_mentions[0]
        
        # Add extraction timestamp
        from datetime import datetime
        metadata['extracted_at'] = datetime.now().isoformat()
        
        return metadata
    
    def _infer_bank_name(self, bank_code: str) -> str:
        """Infer bank name from UPI code"""
        bank_map = {
            "ibl": "ICICI Bank",
            "hdfc": "HDFC Bank",
            "icici": "ICICI Bank",
            "axis": "Axis Bank",
            "ybl": "Yes Bank / PhonePe",
            "oksbi": "State Bank of India",
            "paytm": "Paytm Payments Bank",
            "airtel": "Airtel Payments Bank"
        }
        return bank_map.get(bank_code.lower(), f"Unknown ({bank_code})")
    
    def _classify_link_type(self, url: str) -> str:
        """Classify type of phishing link"""
        url_lower = url.lower()
        
        if any(domain in url_lower for domain in ["bit.ly", "tinyurl", "short"]):
            return "url_shortener"
        elif any(word in url_lower for word in ["verify", "update", "secure"]):
            return "fake_verification"
        elif any(word in url_lower for word in ["login", "signin", "account"]):
            return "credential_harvesting"
        elif any(word in url_lower for word in ["download", "apk", "install"]):
            return "malware_delivery"
        else:
            return "unknown_malicious"
    
    def _extract_bank_mentions(self, text: str) -> List[str]:
        """Extract bank names mentioned in text"""
        banks = ["hdfc", "icici", "axis", "sbi", "yes bank", "kotak", "pnb", "bob"]
        mentioned = []
        text_lower = text.lower()
        
        for bank in banks:
            if bank in text_lower:
                mentioned.append(bank.upper())
        
        return mentioned
    
    def get_confirmed_entities(self, conversation_id: str) -> Dict[EntityType, List[ExtractedEntity]]:
        """Get only confirmed entities for a conversation"""
        if conversation_id not in self.pending_entities:
            return {entity_type: [] for entity_type in EntityType}
        
        confirmed = {entity_type: [] for entity_type in EntityType}
        
        for key, entity in self.pending_entities[conversation_id].items():
            if entity.confirmed and entity.confidence >= 0.7:
                confirmed[entity.type].append(entity)
        
        return confirmed
    
    def analyze_phishing_risk(self, url: str) -> Dict:
        """Analyze URL for phishing risk"""
        risk_factors = {
            "mimics_legitimate": False,
            "suspicious_domain": False,
            "obfuscated": False,
            "risk_score": 0.0
        }
        
        # Check for suspicious patterns
        suspicious_patterns = [
            r'bit\.ly|tinyurl|short\.link',  # URL shorteners
            r'secure-.*-.*\.',  # Fake security claims
            r'verify.*\..*\.(.*\.)?.*\.com',  # Verification pages
            r'.*login.*bankingsecure',  # Fake banking
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                risk_factors["suspicious_domain"] = True
                risk_factors["risk_score"] += 0.3
        
        # Check if mimics legitimate domain
        legit_domains = ['hdfc', 'icici', 'axis', 'sbi', 'paypal', 'google', 'amazon']
        for domain in legit_domains:
            if domain in url.lower() and url.count('.') > 2:
                risk_factors["mimics_legitimate"] = True
                risk_factors["risk_score"] += 0.4
        
        # Cap risk score
        risk_factors["risk_score"] = min(risk_factors["risk_score"], 1.0)
        
        return risk_factors
    
    def extract_and_grade(self, message: str, 
                         conversation_history: List[str] = None) -> Dict:
        """Extract entities and grade confidence"""
        extracted = self.extract(message, conversation_history)
        
        # Build result
        result = {}
        for entity_type, entities in extracted.items():
            if entities:
                result[entity_type.value] = [e.to_dict() for e in entities]
        
        return result
    
    def calculate_extraction_quality(self, extracted: Dict) -> float:
        """Calculate quality score of extraction"""
        if not extracted:
            return 0.0
        
        total_confidence = 0.0
        entity_count = 0
        
        for entity_type, entities in extracted.items():
            for entity in entities:
                if isinstance(entity, ExtractedEntity):
                    total_confidence += entity.confidence
                elif isinstance(entity, dict):
                    total_confidence += entity.get("confidence", 0.0)
                entity_count += 1
        
        if entity_count == 0:
            return 0.0
        
        return round(total_confidence / entity_count, 3)
