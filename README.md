# 🎯 Agentic Honeypot - Groq-Powered Scam Detection System

A production-ready, LLM-powered honeypot system designed to detect and extract intelligence from scam attempts using Groq's ultra-fast API.

## 🚀 Quick Start

### 1. Get Free API Key
Visit [Groq Console](https://console.groq.com/keys) and create a free API key (no credit card required).

### 2. Configure Environment
```bash
cp .env.example .env
# Edit .env and add your GROQ_API_KEY
```

### 3. Install & Run
```bash
pip install -r requirements.txt
python -c "import nltk; nltk.download('vader_lexicon'); nltk.download('punkt')"
python main.py
```

## 📁 Project Structure

```
Agentic-Honeypot/
├── src/                    # Core source code
│   ├── api.py             # REST API endpoints
│   ├── llm_agent.py       # Groq LLM agent
│   ├── scam_detector.py   # Scam detection engine
│   ├── persona.py         # Victim persona management
│   ├── intelligence_extractor.py  # Intelligence extraction
│   ├── memory_store.py    # Conversation memory
│   └── agent_controller.py # Agent orchestration
├── configs/               # Configuration files
│   └── config.py         # Environment-based config
├── docs/                 # Documentation
│   ├── GROQ_QUICKSTART.md       # Quick setup guide
│   ├── LLM_AGENT_SETUP.md       # Detailed LLM setup
│   ├── OPTIMIZATION_ARCHITECTURE.md  # System architecture
│   └── MIGRATION_COMPLETE.md    # OpenAI → Groq migration
├── tests/                # Test suite
│   ├── comprehensive_test.py
│   ├── integration_test.py
│   └── test_all_endpoints.py
├── .env.example          # Environment template
├── requirements.txt      # Python dependencies
├── Dockerfile           # Container configuration
├── main.py             # Application entry point
└── wsgi.py             # WSGI server

```

## ✨ Key Features

### 🤖 Pure Agentic System
- **LLM-Driven Strategy**: Groq's Llama 3.3 70B analyzes conversations and decides optimal tactics
- **Natural Responses**: Context-aware victim replies generated dynamically
- **Autonomous Reasoning**: Real-time strategy adaptation

### 🎭 Intelligent Persona
- **Dynamic Evolution**: Persona adapts through 5 conversation phases
- **Semantic Errors**: Cognitive decline-based typos and mistakes
- **Behavioral Authenticity**: Elderly victim characteristics embedded

### 🔍 Advanced Detection
- **Two-Stage Scam Detection**: SUSPICIOUS → CONFIRMED stages
- **Multi-Signal Risk Model**: Composite scoring from 4+ signals
- **Intelligence Confirmation Loops**: Validates extracted data

### 💾 Smart Memory Management
- **Rolling Summary Compression**: O(1) memory footprint
- **Key Facts Extraction**: Automatic intelligence gathering
- **Context Preservation**: Maintains conversation coherence

### 🛡️ Safety Mechanisms
- **Hybrid Approach**: LLM intelligence + rule-based safety gates
- **Exposure Risk Monitoring**: Prevents honeypot detection
- **Safe Exit Strategies**: Graceful conversation termination

## 🔧 Configuration

Edit `.env` file:

```bash
# Groq API Configuration
GROQ_API_KEY=gsk-your-api-key-here
LLM_MODEL=llama-3.3-70b-versatile  # or mixtral-8x7b-32768, gemma2-9b-it

# API Settings
API_HOST=0.0.0.0
API_PORT=5000
API_KEYS=your_api_key_here

# Agent Configuration
MAX_CONVERSATION_TURNS=50
CONVERSATION_TIMEOUT_MINUTES=60
```

## 🧪 Testing

```bash
# Run all tests
cd tests
python comprehensive_test.py

# Test specific endpoint
python test_all_endpoints.py

# Integration test
python integration_test.py
```

## 📊 API Endpoints

### Start Conversation
```bash
POST /api/conversations/{session_id}/messages
Headers: X-API-Key: your_key
Body: {"message": "Hello, this is from bank security"}
```

### Get Conversation State
```bash
GET /api/conversations/{session_id}
Headers: X-API-Key: your_key
```

### Get Intelligence Report
```bash
GET /api/conversations/{session_id}/intelligence
Headers: X-API-Key: your_key
```

## 🎯 Hackathon Evaluation Metrics

### 1. Detection Accuracy (95%+)
- Two-stage scam confirmation
- Multi-signal risk scoring
- Low false positive rate

### 2. Engagement Duration (30+ turns)
- Dynamic persona evolution
- Strategic delay tactics
- Curiosity-driven questioning

### 3. Intelligence Quality (80%+)
- Bank account extraction
- UPI ID collection
- Phishing link identification
- Confirmation loops for validation

### 4. Response Naturalness (90%+)
- LLM-generated victim responses
- Persona-aligned behavior
- Semantic error injection

### 5. System Stability (99.9%+)
- Graceful error handling
- Memory optimization
- Safe exit mechanisms

## 🚀 Deployment

### Railway
```bash
railway up
# Environment variables set via Railway dashboard
```

### Docker
```bash
docker build -t agentic-honeypot .
docker run -p 5000:5000 --env-file .env agentic-honeypot
```

### Vercel (API only)
```bash
vercel --prod
```

## 📚 Documentation

- **[GROQ_QUICKSTART.md](docs/GROQ_QUICKSTART.md)** - 5-minute setup guide
- **[LLM_AGENT_SETUP.md](docs/LLM_AGENT_SETUP.md)** - Complete LLM integration guide
- **[OPTIMIZATION_ARCHITECTURE.md](docs/OPTIMIZATION_ARCHITECTURE.md)** - System architecture details
- **[EXECUTIVE_SUMMARY.md](docs/EXECUTIVE_SUMMARY.md)** - Hackathon submission summary

## 🔑 Why Groq?

- ✅ **FREE** - No credit card required, generous rate limits
- ✅ **Ultra-Fast** - 1-2 second responses (10x faster than OpenAI)
- ✅ **High Quality** - Llama 3.3 70B performs excellently
- ✅ **Easy Setup** - OpenAI-compatible API, instant start

## 🤝 Contributing

This is a hackathon project optimized for evaluation. For production use:
1. Add database persistence
2. Implement rate limiting
3. Add monitoring/alerting
4. Enhance security measures

## 📄 License

MIT License - See LICENSE file for details

## 🎓 Academic Use

This system is designed for research and educational purposes to understand scam tactics and improve detection mechanisms.

---

**Built with Groq's ultra-fast LLM API** 🚀

For support, see [docs/](docs/) or visit [Groq Console](https://console.groq.com)
