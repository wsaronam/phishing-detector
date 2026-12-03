import axios from 'axios';
import { getClientId } from './clientId.js';




const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';


const apiClient = axios.create({
    baseURL: API_BASE_URL,
    timeout: 10000, // 10 seconds
    // Tells the API which visitor this is, so each person only sees their own history
    headers: { 'X-Client-Id': getClientId() },
})


/**
 * Turns any failed request into a sentence we can show the user.
 * (An Error object can't be rendered by React, so never put one in the UI.)
 */
export function getErrorMessage(err) {
    const detail = err?.response?.data?.detail;
    // FastAPI validation errors: [{ msg: 'Value error, ...' }]
    if (Array.isArray(detail) && typeof detail[0]?.msg === 'string') {
        return detail[0].msg.replace(/^Value error, /, '');
    }
    if (typeof detail === 'string') {
        return detail;
    }
    if (err?.code === 'ECONNABORTED') {
        return 'The server took too long to respond. Please try again.';
    }
    return 'Something went wrong while analyzing this URL. Please try again.';
}


export async function analyzeUrl(url) {
    const response = await apiClient.post('/api/analyze', { url });
    return response.data;
}


export async function getScanHistory() {
    const response = await apiClient.get('/api/history');
    return response.data;
}


export async function deleteScan(scanId) {
    await apiClient.delete(`/api/history/${scanId}`);
}