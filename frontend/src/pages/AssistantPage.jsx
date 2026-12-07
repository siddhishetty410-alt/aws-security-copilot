import { useState, useRef, useEffect } from 'react'
import { Bot, Send, User, AlertCircle, Sparkles, RefreshCw } from 'lucide-react'
import ReactMarkdown from 'react-markdown'
import MainLayout from '../layouts/MainLayout'
import LoadingSpinner from '../components/common/LoadingSpinner'
import { useApp } from '../context/AppContext'
import { sendMessage } from '../services/api'

const SESSION_ID = `session-${Date.now()}`

const SUGGESTED_QUESTIONS = [
  'Summarize my security findings',
  'Which IAM policies have wildcard permissions?',
  'Are my S3 buckets publicly accessible?',
  'Which EC2 instances have public exposure?',
  'Show me the riskiest IAM relationships',
  'Generate Terraform to fix S3 public access',
]

function Message({ msg }) {
  const isUser = msg.role === 'user'
  return (
    <div className={`flex gap-3 ${isUser ? 'flex-row-reverse' : ''}`}>
      <div className={`p-2 rounded-full flex-shrink-0 h-8 w-8 flex items-center justify-center ${
        isUser ? 'bg-cyber-blue/20' : 'bg-cyber-purple/20'
      }`}>
        {isUser ? (
          <User className="h-4 w-4 text-cyber-blue" />
        ) : (
          <Bot className="h-4 w-4 text-cyber-purple" />
        )}
      </div>
      <div className={`max-w-[75%] ${isUser ? 'items-end' : 'items-start'} flex flex-col gap-1`}>
        {!isUser && msg.is_demo && (
          <div className="flex items-center gap-1 text-xs text-yellow-500">
            <AlertCircle className="h-3 w-3" /> Demo Response
          </div>
        )}
        <div className={`rounded-xl px-4 py-3 text-sm leading-relaxed ${
          isUser
            ? 'bg-cyber-blue/20 text-white border border-cyber-blue/20'
            : 'bg-navy-700 text-gray-200 border border-navy-500'
        }`}>
          {isUser ? (
            <p>{msg.content}</p>
          ) : (
            <div className="prose prose-invert prose-sm max-w-none
              prose-headings:text-cyber-blue prose-headings:font-semibold
              prose-code:text-cyber-cyan prose-code:bg-navy-900 prose-code:px-1 prose-code:rounded
              prose-pre:bg-navy-900 prose-pre:border prose-pre:border-navy-500">
              <ReactMarkdown>{msg.content}</ReactMarkdown>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

export default function AssistantPage() {
  const { scan } = useApp()
  const [messages, setMessages] = useState([])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const bottomRef = useRef(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages])

  const send = async (text) => {
    const msg = text.trim()
    if (!msg || loading) return
    setInput('')

    const userMsg = { role: 'user', content: msg, is_demo: false }
    setMessages(prev => [...prev, userMsg])
    setLoading(true)

    try {
      const { data } = await sendMessage(msg, SESSION_ID, scan?.scan_id)
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: data.response,
        is_demo: data.is_demo,
      }])
    } catch (err) {
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: `Sorry, I encountered an error: ${err.message}. Please try again.`,
        is_demo: false,
      }])
    } finally {
      setLoading(false)
    }
  }

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      send(input)
    }
  }

  return (
    <MainLayout title="AI Security Assistant">
      <div className="flex flex-col h-[calc(100vh-120px)] max-w-4xl mx-auto">
        {/* Header */}
        <div className="card mb-4 flex items-center gap-3">
          <div className="p-2 bg-cyber-purple/10 rounded-lg border border-cyber-purple/20">
            <Sparkles className="h-5 w-5 text-cyber-purple" />
          </div>
          <div>
            <div className="text-sm font-semibold text-white">AI Security Assistant</div>
            <div className="text-xs text-gray-400">
              {scan
                ? `Analyzing scan ${scan.scan_id?.slice(-8)} · ${scan.finding_count} findings in context`
                : 'Run a scan to provide security context to the assistant'}
            </div>
          </div>
          {!scan?.scan_id && (
            <span className="ml-auto text-xs text-yellow-400 bg-yellow-500/10 px-2 py-1 rounded-full border border-yellow-500/20">
              No scan data
            </span>
          )}
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto space-y-4 mb-4">
          {messages.length === 0 && (
            <div className="flex flex-col items-center justify-center h-full gap-6">
              <Bot className="h-16 w-16 text-cyber-purple/40" />
              <div className="text-center">
                <p className="text-gray-400 text-sm">Ask me anything about your AWS security posture</p>
                <p className="text-xs text-gray-600 mt-1">Powered by Amazon Bedrock · Falls back to demo responses when not configured</p>
              </div>
              <div className="grid grid-cols-2 gap-2 w-full max-w-lg">
                {SUGGESTED_QUESTIONS.map(q => (
                  <button
                    key={q}
                    onClick={() => send(q)}
                    className="text-xs text-gray-400 hover:text-white bg-navy-700 hover:bg-navy-600 border border-navy-500 rounded-lg px-3 py-2 text-left transition-colors"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((msg, i) => (
            <Message key={i} msg={msg} />
          ))}

          {loading && (
            <div className="flex gap-3">
              <div className="p-2 rounded-full bg-cyber-purple/20 h-8 w-8 flex items-center justify-center">
                <Bot className="h-4 w-4 text-cyber-purple" />
              </div>
              <div className="bg-navy-700 border border-navy-500 rounded-xl px-4 py-3">
                <div className="flex gap-1">
                  <span className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '0ms' }} />
                  <span className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '150ms' }} />
                  <span className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '300ms' }} />
                </div>
              </div>
            </div>
          )}

          <div ref={bottomRef} />
        </div>

        {/* Input */}
        <div className="card flex items-end gap-3">
          <textarea
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Ask about your AWS security... (Enter to send, Shift+Enter for new line)"
            rows={2}
            className="flex-1 bg-transparent text-sm text-gray-200 placeholder-gray-600 outline-none resize-none"
          />
          <button
            onClick={() => send(input)}
            disabled={!input.trim() || loading}
            className="p-3 bg-cyber-blue/20 text-cyber-blue border border-cyber-blue/40 rounded-lg hover:bg-cyber-blue/30 transition-colors disabled:opacity-40 disabled:cursor-not-allowed flex-shrink-0"
          >
            <Send className="h-4 w-4" />
          </button>
        </div>
      </div>
    </MainLayout>
  )
}
