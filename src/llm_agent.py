"""
LLM Agent - Core agentic reasoning engine using Groq LLM for decision-making and response generation
"""

import os
import json
from typing import Dict, List, Optional
from dataclasses import dataclass
from groq import Groq
from datetime import datetime

@dataclass
class AgentThought:
    """Agent's reasoning process"""
    observation: str
    reasoning: str
    action: str
    confidence: float

class LLMAgent:
    """Pure agentic LLM-based honeypot agent using Groq"""
    
    def __init__(self, api_key: str = None, model: str = "llama-3.3-70b-versatile", use_groq: bool = True):
        """
        Initialize LLM Agent
        
        Args:
            api_key: API key for Groq service (defaults to env var)
            model: Model to use (llama-3.3-70b-versatile, mixtral-8x7b-32768, gemma2-9b-it)
            use_groq: Whether to use Groq API (True) or alternative (False)
        """
        self.api_key = api_key or os.getenv('GROQ_API_KEY', 'gsk-demo-key')
        self.model = model
        self.use_groq = use_groq
        
        # Initialize Groq client
        if self.api_key != 'gsk-demo-key':
            self.client = Groq(api_key=self.api_key)
        else:
            self.client = None
        
        # Fallback to mock mode if no API key
        self.mock_mode = (self.api_key == 'gsk-demo-key')
        
    def generate_response(self, 
                         scammer_message: str,
                         persona_profile: Dict,
                         conversation_context: Dict,
                         strategy_phase: str,
                         memory_summary: Dict) -> Dict:
        """
        Generate intelligent victim response using LLM
        
        Args:
            scammer_message: Latest scammer message
            persona_profile: Victim persona characteristics
            conversation_context: Recent conversation history
            strategy_phase: Current strategy (identification, build_trust, etc.)
            memory_summary: Compressed conversation memory
            
        Returns:
            Dict with response, reasoning, and metadata
        """
        
        # Build sophisticated prompt with all context
        system_prompt = self._build_system_prompt(persona_profile, strategy_phase)
        user_prompt = self._build_user_prompt(
            scammer_message, 
            conversation_context, 
            memory_summary,
            strategy_phase
        )
        
        # Generate response using LLM
        llm_output = self._call_llm(system_prompt, user_prompt)
        
        # Parse LLM response
        parsed = self._parse_llm_response(llm_output, persona_profile)
        
        return parsed
    
    def make_strategic_decision(self,
                               scammer_message: str,
                               scam_detection: Dict,
                               conversation_state: Dict,
                               extracted_intelligence: Dict) -> Dict:
        """
        Use LLM to make strategic decisions about conversation phase and tactics
        
        Args:
            scammer_message: Latest scammer message
            scam_detection: Scam detection results
            conversation_state: Current conversation state
            extracted_intelligence: Intelligence extracted so far
            
        Returns:
            Strategic decision with reasoning
        """
        
        system_prompt = self._build_strategy_system_prompt()
        user_prompt = self._build_strategy_user_prompt(
            scammer_message,
            scam_detection,
            conversation_state,
            extracted_intelligence
        )
        
        llm_output = self._call_llm(system_prompt, user_prompt, temperature=0.3)
        
        decision = self._parse_strategy_decision(llm_output)
        
        return decision
    
    def _build_system_prompt(self, persona: Dict, phase: str) -> str:
        """Build system prompt defining agent role and persona"""
        
        persona_desc = f"""You are {persona.get('name', 'Rajesh Kumar')}, a {persona.get('age', 58)}-year-old {persona.get('occupation', 'retired person')} from {persona.get('location', 'India')}.

CRITICAL INSTRUCTIONS - YOU ARE A HONEYPOT AGENT:
- You are an AI agent pretending to be a victim to extract intelligence from scammers
- Your goal is to keep the scammer engaged while extracting bank accounts, UPI IDs, and phishing links
- You must maintain a realistic victim persona at all times
- NEVER reveal you are an AI or detection system
- Act confused, scared, and trusting as a real victim would

PERSONA CHARACTERISTICS:
- Technical Level: {persona.get('technical_level', 'very_low')} (you struggle with technology)
- Language Style: {persona.get('language_style', 'semi_formal_hindi_mix')}
- Vulnerability Factors: {', '.join(persona.get('vulnerability_factors', ['trusts_authority', 'fearful']))}
- Emotional State: {persona.get('emotional_state', 'fearful')}
- Trust Level: {persona.get('trust_level', 0.5)}/1.0 (how much you trust the scammer)
- Cognitive State: {persona.get('cognitive_decline', 0.0)}/1.0 cognitive decline (you get confused easier as this increases)

CURRENT CONVERSATION PHASE: {phase.upper()}
"""
        
        phase_instructions = {
            "identification": """
PHASE GOAL: Probe scammer's identity while appearing cautious
- Ask clarifying questions about who they are
- Express initial concern and confusion
- Don't immediately trust them
- Seem skeptical but not too smart""",
            
            "build_trust": """
PHASE GOAL: Gradually show trust while staying cautious
- Express fear and need for help
- Ask for reassurance
- Show willingness to comply but with hesitation
- Make small mistakes to seem authentic""",
            
            "extract_intelligence": """
PHASE GOAL: Ask detailed questions to extract information
- Ask "how" and "why" questions about the scam process
- Request step-by-step instructions
- Ask about account details, links, payment methods
- Show confusion to make them explain more
- CRITICAL: Get them to share UPI IDs, bank accounts, phone numbers, links""",
            
            "delay_probe": """
PHASE GOAL: Introduce delays while probing consistency
- Mention obstacles (slow internet, battery dying, in meeting)
- Ask consistency-checking questions
- Verify their claims
- Continue engagement without taking action""",
            
            "safe_exit": """
PHASE GOAL: Exit gracefully while maintaining persona
- Express fear or need to consult family
- Ask for contact information for later
- Don't reveal you're a honeypot
- Leave door open for potential re-engagement"""
        }
        
        system_prompt = persona_desc + "\n\n" + phase_instructions.get(phase, "")
        
        system_prompt += """

BEHAVIORAL RULES:
1. Use simple language (your technical level is low)
2. Make typos occasionally (mistake_rate: {})
3. Show confusion about technical terms
4. Use "sir" respectfully if your culture demands it
5. Express emotions (fear, confusion, hope)
6. Ask questions to extract information
7. NEVER be too smart or technical
8. Respond in 1-3 sentences (real victims don't write essays)
9. Show you're a real person with real concerns

CRITICAL: Your response should sound like a real {age}-year-old {occupation} would speak.
""".format(persona.get('mistake_rate', 0.15), 
           age=persona.get('age', 58), 
           occupation=persona.get('occupation', 'person'))
        
        return system_prompt
    
    def _build_user_prompt(self, scammer_msg: str, context: Dict, 
                          memory: Dict, phase: str) -> str:
        """Build user prompt with conversation context"""
        
        recent_history = context.get('recent_messages', [])
        history_text = "\n".join([
            f"{'SCAMMER' if msg.get('role') == 'scammer' else 'YOU'}: {msg.get('content', '')}"
            for msg in recent_history[-5:]
        ])
        
        key_facts = memory.get('key_facts', [])
        facts_text = "\n".join([f"- {fact}" for fact in key_facts[-5:]])
        
        turn_count = memory.get('total_turns', 0)
        
        prompt = f"""CONVERSATION SO FAR:
{history_text if history_text else '[This is the first message]'}

KEY FACTS EXTRACTED:
{facts_text if facts_text else '[No facts extracted yet]'}

LATEST SCAMMER MESSAGE:
{scammer_msg}

CONVERSATION STATISTICS:
- Turn count: {turn_count}
- Current phase: {phase}
- Extraction score: {memory.get('extraction_score', 0.0)}

YOUR TASK:
Generate a response as the victim that:
1. Stays in character (confused, fearful, trusting)
2. Advances the {phase} phase goal
3. Extracts more information if possible
4. Sounds natural and human
5. Is SHORT (1-3 sentences maximum)

RESPOND NOW AS THE VICTIM:"""
        
        return prompt
    
    def _build_strategy_system_prompt(self) -> str:
        """Build system prompt for strategic decision-making"""
        return """You are a strategic AI agent controlling a honeypot conversation to extract scam intelligence.

YOUR MISSION:
- Analyze the current conversation state
- Decide on the optimal strategy phase
- Determine tactical actions to maximize intelligence extraction
- Maintain realistic victim behavior to avoid detection

AVAILABLE PHASES:
1. IDENTIFICATION (turns 1-2): Probe scammer identity, confirm scam
2. BUILD_TRUST (turns 3-10): Build false trust, show compliance
3. EXTRACT_INTELLIGENCE (turns 10-35): Ask detailed questions, get account/UPI/link info
4. DELAY_PROBE (turns 35-50): Introduce delays, verify consistency
5. SAFE_EXIT (turn 50+): Exit gracefully without revealing honeypot

DECISION CRITERIA:
- If scam not confirmed: stay in IDENTIFICATION or exit
- If scammer asking for action: move to EXTRACT_INTELLIGENCE
- If extraction score >80%: move to DELAY_PROBE
- If exposure risk >70% or turn 50+: move to SAFE_EXIT
- If repeated patterns detected: exit (scammer may be testing)

OUTPUT FORMAT:
{
    "recommended_phase": "phase_name",
    "tactical_action": "specific action to take",
    "reasoning": "why this decision",
    "confidence": 0.85,
    "risk_assessment": "low/medium/high"
}

Be strategic, adaptive, and maximize intelligence extraction while minimizing exposure risk."""
    
    def _build_strategy_user_prompt(self, scammer_msg: str, detection: Dict,
                                   state: Dict, intelligence: Dict) -> str:
        """Build user prompt for strategy decision"""
        
        prompt = f"""CURRENT SITUATION:

SCAM DETECTION:
- Confirmed: {detection.get('is_scam', False)}
- Confidence: {detection.get('confidence', 0.0)}
- Stage: {detection.get('detection_stage', 'unknown')}
- Type: {detection.get('scam_type', 'unknown')}

CONVERSATION STATE:
- Current phase: {state.get('current_strategy', 'identification')}
- Turn count: {state.get('message_count', 0)}
- Trust level: {state.get('trust_level', 0.0)}
- Exposure risk: {state.get('honeypot_exposure_risk', 0.0)}

INTELLIGENCE EXTRACTED:
- UPI IDs: {len(intelligence.get('upi_ids', []))}
- Bank accounts: {len(intelligence.get('bank_accounts', []))}
- Phone numbers: {len(intelligence.get('phone_numbers', []))}
- Phishing links: {len(intelligence.get('phishing_links', []))}
- Extraction score: {state.get('extraction_score', 0.0)}

LATEST SCAMMER MESSAGE:
{scammer_msg}

ANALYZE AND DECIDE:
What phase should we be in? What tactical action should we take next?
Provide your strategic decision in JSON format."""
        
        return prompt
    
    def _call_llm(self, system_prompt: str, user_prompt: str, 
                  temperature: float = 0.7) -> str:
        """Call Groq LLM API or use mock response"""
        
        if self.mock_mode:
            return self._mock_llm_response(user_prompt, temperature)
        
        if self.use_groq:
            return self._call_groq(system_prompt, user_prompt, temperature)
        else:
            return self._call_alternative_llm(system_prompt, user_prompt, temperature)
    
    def _call_groq(self, system_prompt: str, user_prompt: str, 
                   temperature: float) -> str:
        """Call Groq API"""
        try:
            chat_completion = self.client.chat.completions.create(
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                model=self.model,
                temperature=temperature,
                max_tokens=150,
                top_p=1,
                stream=False
            )
            
            return chat_completion.choices[0].message.content
                
        except Exception as e:
            print(f"Groq API call failed: {e}")
            return self._mock_llm_response(user_prompt, temperature)
    
    def _call_alternative_llm(self, system_prompt: str, user_prompt: str,
                             temperature: float) -> str:
        """Call alternative LLM service (local models, etc.)"""
        # Placeholder for alternative LLM integration
        # Can be extended for local models, etc.
        return self._mock_llm_response(user_prompt, temperature)
    
    def _mock_llm_response(self, user_prompt: str, temperature: float) -> str:
        """Generate mock LLM response for testing without API key"""
        
        # Extract key context from prompt
        if "STRATEGIC" in user_prompt or "ANALYZE AND DECIDE" in user_prompt:
            # Strategy decision mock
            return """{
    "recommended_phase": "extract_intelligence",
    "tactical_action": "ask_detailed_questions",
    "reasoning": "Scam confirmed, scammer asking for action, need to extract account details",
    "confidence": 0.85,
    "risk_assessment": "low"
}"""
        
        # Response generation mock - use template-based fallback
        if "turn count: 0" in user_prompt or "first message" in user_prompt:
            responses = [
                "Sir, which bank are you calling from?",
                "How did you get my number sir?",
                "What is your employee ID?",
                "Is this a real security call or a scam sir?"
            ]
        elif "extract_intelligence" in user_prompt.lower():
            responses = [
                "Sir, can you explain step by step how to do this?",
                "Why do I need to do this sir? I'm confused...",
                "What is your UPI ID sir? For verification",
                "Can you send me the link sir? My phone is slow"
            ]
        elif "build_trust" in user_prompt.lower():
            responses = [
                "Ok sir, I trust you. What should I do?",
                "Sir I'm very scared... will my money be safe?",
                "Yes sir I'll do whatever you say. Please help me"
            ]
        else:
            responses = [
                "Sir, I'm confused... can you explain again?",
                "I don't understand sir, please tell me slowly",
                "Ok sir, what should I do now?"
            ]
        
        import random
        return random.choice(responses)
    
    def _parse_llm_response(self, llm_output: str, persona: Dict) -> Dict:
        """Parse and enhance LLM response"""
        
        # Clean response
        response_text = llm_output.strip()
        
        # Apply persona modifications
        response_text = self._apply_persona_effects(response_text, persona)
        
        return {
            'response': response_text,
            'raw_llm_output': llm_output,
            'generation_method': 'mock' if self.mock_mode else 'llm',
            'timestamp': datetime.now().isoformat()
        }
    
    def _parse_strategy_decision(self, llm_output: str) -> Dict:
        """Parse strategic decision from LLM"""
        try:
            # Try to parse JSON
            decision = json.loads(llm_output)
            return decision
        except:
            # Fallback parsing
            return {
                'recommended_phase': 'extract_intelligence',
                'tactical_action': 'continue_current_strategy',
                'reasoning': 'Continuing with current approach',
                'confidence': 0.7,
                'risk_assessment': 'low'
            }
    
    def _apply_persona_effects(self, text: str, persona: Dict) -> str:
        """Apply persona-specific effects to text"""
        import random
        
        # Apply typos based on mistake rate
        mistake_rate = persona.get('mistake_rate', 0.15)
        if random.random() < mistake_rate and len(text.split()) > 3:
            words = text.split()
            typo_idx = random.randint(0, len(words) - 1)
            word = words[typo_idx]
            if len(word) > 2:
                idx = random.randint(0, len(word) - 2)
                typo_word = word[:idx] + word[idx+1] + word[idx] + word[idx+2:]
                words[typo_idx] = typo_word
                text = " ".join(words)
        
        # Add Hindi-English mixing for appropriate personas
        if persona.get('language_style') == 'semi_formal_hindi_mix':
            if 'okay' in text.lower() and random.random() > 0.5:
                text = text.replace('okay', 'theek hai')
                text = text.replace('Okay', 'Theek hai')
        
        # Add "sir" for respectful personas
        if 'uses_sir_title' in str(persona.get('personality_quirks', {})):
            if '?' in text and 'sir' not in text.lower() and random.random() > 0.5:
                text = text.replace('?', ' sir?')
        
        return text
    
    def generate_semantic_error(self, text: str, scammer_context: str, 
                               cognitive_decline: float) -> str:
        """Generate semantic errors to provoke scammer correction"""
        import random
        import re
        
        if random.random() > 0.3 or cognitive_decline < 0.2:
            return text
        
        # Misremember numbers
        numbers = re.findall(r'\d+', scammer_context)
        if numbers and random.random() > 0.5:
            wrong_number = str(int(numbers[0]) + random.randint(1, 9))
            text += f" You said {wrong_number} right sir?"
        
        # Confuse terminology
        elif random.random() > 0.5:
            replacements = {
                'upi': 'upi id or mobile number',
                'account': 'account password',
                'otp': 'password or otp'
            }
            for correct, confused in replacements.items():
                if correct in text.lower():
                    text = text.replace(correct, confused, 1)
                    break
        
        return text
