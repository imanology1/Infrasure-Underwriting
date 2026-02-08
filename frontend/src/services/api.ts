import axios from 'axios'
import type {
  AssessmentDetail,
  AssessmentSummary,
  CopilotResponse,
  InsightsResponse,
  PortfolioSummary,
  User,
} from '../types'

const api = axios.create({
  baseURL: '/api/v1',
})

// Attach JWT token to every request
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Auth
export async function login(email: string, password: string) {
  const { data } = await api.post<{ access_token: string }>('/auth/login', {
    email,
    password,
  })
  localStorage.setItem('token', data.access_token)
  return data
}

export async function getMe(): Promise<User> {
  const { data } = await api.get<User>('/auth/me')
  return data
}

export function logout() {
  localStorage.removeItem('token')
}

// Assessments
export async function createAssessment(
  domain: string,
  companyName?: string,
  industry?: string,
): Promise<AssessmentDetail> {
  const { data } = await api.post<AssessmentDetail>('/assessments/', {
    domain,
    company_name: companyName || null,
    industry: industry || null,
  })
  return data
}

export async function listAssessments(params?: {
  page?: number
  page_size?: number
  min_score?: number
  max_score?: number
  sort_by?: string
  sort_order?: string
}): Promise<AssessmentSummary[]> {
  const { data } = await api.get<AssessmentSummary[]>('/assessments/', {
    params,
  })
  return data
}

export async function getAssessment(id: string): Promise<AssessmentDetail> {
  const { data } = await api.get<AssessmentDetail>(`/assessments/${id}`)
  return data
}

// Portfolio
export async function getPortfolioSummary(): Promise<PortfolioSummary> {
  const { data } = await api.get<PortfolioSummary>('/portfolio/summary')
  return data
}

export async function getPortfolioAssessments(params?: {
  page?: number
  page_size?: number
  min_score?: number
  max_score?: number
  sort_by?: string
  sort_order?: string
  industry?: string
}): Promise<AssessmentSummary[]> {
  const { data } = await api.get<AssessmentSummary[]>(
    '/portfolio/assessments',
    { params },
  )
  return data
}

// Copilot
export async function queryCopilot(
  query: string,
  assessmentId?: string,
): Promise<CopilotResponse> {
  const { data } = await api.post<CopilotResponse>('/copilot/query', {
    query,
    assessment_id: assessmentId || null,
  })
  return data
}

export async function getInsights(
  assessmentId: string,
): Promise<InsightsResponse> {
  const { data } = await api.get<InsightsResponse>(
    `/copilot/insights/${assessmentId}`,
  )
  return data
}

// Risk
export async function simulateOutage(
  providerName: string,
  durationHours: number = 4,
) {
  const { data } = await api.post('/risk/simulate', {
    provider_name: providerName,
    duration_hours: durationHours,
  })
  return data
}

export async function getPortfolioRiskSummary() {
  const { data } = await api.get('/risk/summary')
  return data
}

export default api
