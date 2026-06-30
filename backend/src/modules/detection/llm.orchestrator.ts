import axios from 'axios';
import { logger } from '../../shared/utils/logger';
import { LLMAnalysis, RiskLevel } from '../../shared/types';

// ─── Provider interfaces ───────────────────────────────────────────────────────

type LLMProvider = 'claude' | 'openai' | 'ollama';

interface LLMResponse {
  content: string;
  model: string;
  provider: LLMProvider;
  latencyMs: number;
  tokensUsed?: number;
}

// ─── Claude (Anthropic) ───────────────────────────────────────────────────────

async function callClaude(prompt: string, systemPrompt: string): Promise<LLMResponse> {
  const start = Date.now();
  const response = await axios.post(
    'https://api.anthropic.com/v1/messages',
    {
      model: 'claude-sonnet-4-6',
      max_tokens: 1024,
      system: systemPrompt,
      messages: [{ role: 'user', content: prompt }],
    },
    {
      headers: {
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      timeout: 30000,
    }
  );
  return {
    content: response.data.content[0].text,
    model: response.data.model,
    provider: 'claude',
    latencyMs: Date.now() - start,
    tokensUsed: response.data.usage?.output_tokens,
  };
}

// ─── OpenAI ───────────────────────────────────────────────────────────────────

async function callOpenAI(prompt: string, systemPrompt: string): Promise<LLMResponse> {
  const start = Date.now();
  const response = await axios.post(
    'https://api.openai.com/v1/chat/completions',
    {
      model: 'gpt-4o-mini',
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: prompt },
      ],
      max_tokens: 1024,
      temperature: 0.1,
    },
    {
      headers: {
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
        'content-type': 'application/json',
      },
      timeout: 30000,
    }
  );
  return {
    content: response.data.choices[0].message.content,
    model: response.data.model,
    provider: 'openai',
    latencyMs: Date.now() - start,
    tokensUsed: response.data.usage?.completion_tokens,
  };
}

// ─── Ollama (local fallback) ───────────────────────────────────────────────────

async function callOllama(prompt: string, systemPrompt: string): Promise<LLMResponse> {
  const start = Date.now();
  const response = await axios.post(
    `${process.env.OLLAMA_BASE_URL || 'http://localhost:11434'}/api/chat`,
    {
      model: 'llama3.2',
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: prompt },
      ],
      stream: false,
    },
    { timeout: 60000 }
  );
  return {
    content: response.data.message.content,
    model: response.data.model || 'llama3.2',
    provider: 'ollama',
    latencyMs: Date.now() - start,
  };
}

// ─── System prompt ────────────────────────────────────────────────────────────

const SECURITY_SYSTEM_PROMPT = `You are a senior cybersecurity analyst with 20+ years of experience in threat intelligence, incident response, and SOC operations. You analyze security log events and detect threats.

CRITICAL RULES:
1. NEVER suggest or provide destructive mitigation actions (no system shutdowns, no data deletion, no firewall changes without human approval)
2. ALL recommendations must require human approval before execution
3. Be precise and evidence-based - cite specific indicators from the log data
4. Return analysis ONLY as valid JSON matching the specified schema
5. Do not hallucinate threat indicators - only report what is present in the data

Your role: ANALYZE and RECOMMEND. Never act.`;

// ─── Orchestrator ─────────────────────────────────────────────────────────────

export class LLMOrchestrator {
  private providers: LLMProvider[];

  constructor() {
    this.providers = [
      (process.env.PRIMARY_LLM as LLMProvider) || 'claude',
      (process.env.FALLBACK_LLM as LLMProvider) || 'openai',
      (process.env.TERTIARY_LLM as LLMProvider) || 'ollama',
    ];
  }

  private async callProvider(
    provider: LLMProvider,
    prompt: string,
    systemPrompt: string
  ): Promise<LLMResponse> {
    switch (provider) {
      case 'claude':  return callClaude(prompt, systemPrompt);
      case 'openai':  return callOpenAI(prompt, systemPrompt);
      case 'ollama':  return callOllama(prompt, systemPrompt);
      default:        throw new Error(`Unknown LLM provider: ${provider}`);
    }
  }

  async analyzeSecurityEvent(
    logData: Record<string, unknown>,
    context: {
      ruleTriggered?: string;
      category?: string;
      evidence?: Record<string, unknown>;
    }
  ): Promise<LLMAnalysis> {
    const prompt = `Analyze this security log event and return JSON only:

LOG EVENT:
${JSON.stringify(logData, null, 2)}

DETECTION CONTEXT:
${JSON.stringify(context, null, 2)}

Return ONLY valid JSON matching this schema:
{
  "riskLevel": "INFO|LOW|MEDIUM|HIGH|CRITICAL",
  "summary": "1-2 sentence summary of the threat",
  "threatIndicators": ["indicator1", "indicator2"],
  "mitigationRecommendations": [
    {
      "title": "action title",
      "description": "what to do",
      "requiresApproval": true,
      "priority": "immediate|short_term|long_term"
    }
  ],
  "confidence": 0.0,
  "attackPhase": "reconnaissance|weaponization|delivery|exploitation|installation|c2|actions",
  "mitreAttackId": "Txxxx or null",
  "falsePositiveLikelihood": "low|medium|high"
}`;

    let lastError: Error | null = null;

    for (const provider of this.providers) {
      try {
        logger.info(`LLM analysis attempt`, { provider });
        const start = Date.now();
        const response = await this.callProvider(provider, prompt, SECURITY_SYSTEM_PROMPT);

        // Strict JSON parsing - strip any markdown fences
        const cleaned = response.content
          .replace(/^```json\s*/i, '')
          .replace(/```\s*$/i, '')
          .trim();
        
        const parsed = JSON.parse(cleaned);
        
        // Validate required fields
        if (!parsed.riskLevel || !parsed.summary || typeof parsed.confidence !== 'number') {
          throw new Error('LLM response missing required fields');
        }

        // Clamp confidence to [0, 1]
        parsed.confidence = Math.max(0, Math.min(1, parsed.confidence));

        return {
          model: response.model,
          provider: provider,
          riskLevel: parsed.riskLevel as RiskLevel,
          summary: String(parsed.summary).substring(0, 500),
          threatIndicators: Array.isArray(parsed.threatIndicators)
            ? parsed.threatIndicators.slice(0, 20).map(String)
            : [],
          mitigationRecommendations: Array.isArray(parsed.mitigationRecommendations)
            ? parsed.mitigationRecommendations.slice(0, 10)
            : [],
          confidence: parsed.confidence,
          analysisTime: Date.now() - start,
          attackPhase: parsed.attackPhase || null,
          mitreAttackId: parsed.mitreAttackId || null,
          falsePositiveLikelihood: parsed.falsePositiveLikelihood || 'medium',
        };

      } catch (err) {
        lastError = err as Error;
        logger.warn(`LLM provider failed, trying next`, { provider, error: (err as Error).message });
        continue;
      }
    }

    // All providers failed - return safe fallback
    logger.error('All LLM providers failed', { lastError: lastError?.message });
    return {
      model: 'fallback',
      provider: 'none',
      riskLevel: 'MEDIUM' as RiskLevel,
      summary: 'Automated LLM analysis unavailable. Manual review required.',
      threatIndicators: [],
      mitigationRecommendations: [{ 
        title: 'Manual Review Required',
        description: 'LLM analysis failed. A security analyst should review this event manually.',
        requiresApproval: true,
        priority: 'immediate',
      }],
      confidence: 0,
      analysisTime: 0,
    };
  }

  async generateMitigationPlan(
    alert: Record<string, unknown>,
    organizationContext?: Record<string, unknown>
  ): Promise<MitigationPlan> {
    const prompt = `Generate a detailed, safe mitigation plan for this security alert. 
ALL actions must require explicit human approval. NEVER suggest automated destructive actions.

ALERT:
${JSON.stringify(alert, null, 2)}

ORG CONTEXT:
${JSON.stringify(organizationContext || {}, null, 2)}

Return ONLY valid JSON:
{
  "immediateActions": [{"step": 1, "action": "...", "rationale": "...", "requiresApproval": true, "estimatedTime": "5min"}],
  "shortTermActions": [{"step": 1, "action": "...", "rationale": "...", "requiresApproval": true, "estimatedTime": "1h"}],
  "longTermActions": [{"step": 1, "action": "...", "rationale": "...", "requiresApproval": true, "estimatedTime": "1w"}],
  "containmentStrategy": "...",
  "recoverySteps": ["..."],
  "lessonsLearned": ["..."]
}`;

    for (const provider of this.providers) {
      try {
        const response = await this.callProvider(provider, prompt, SECURITY_SYSTEM_PROMPT);
        const cleaned = response.content.replace(/^```json\s*/i, '').replace(/```\s*$/i, '').trim();
        return JSON.parse(cleaned) as MitigationPlan;
      } catch {
        continue;
      }
    }

    return {
      immediateActions: [{ step: 1, action: 'Isolate affected system (manual)', rationale: 'Prevent further compromise', requiresApproval: true, estimatedTime: '5min' }],
      shortTermActions: [],
      longTermActions: [],
      containmentStrategy: 'Manual assessment required',
      recoverySteps: ['Contact security team immediately'],
      lessonsLearned: [],
    };
  }
}

export interface MitigationPlan {
  immediateActions: { step: number; action: string; rationale: string; requiresApproval: boolean; estimatedTime: string }[];
  shortTermActions: { step: number; action: string; rationale: string; requiresApproval: boolean; estimatedTime: string }[];
  longTermActions: { step: number; action: string; rationale: string; requiresApproval: boolean; estimatedTime: string }[];
  containmentStrategy: string;
  recoverySteps: string[];
  lessonsLearned: string[];
}

// Singleton
export const llmOrchestrator = new LLMOrchestrator();
