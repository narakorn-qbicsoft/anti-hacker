/**
 * Security News Feed
 * ดึงข่าว security จากแหล่งต่างๆ ระดับโลก
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');

class SecurityNewsFeed {
  constructor() {
    this.cacheDir = path.join(__dirname, '../../cache');
    this.cacheFile = path.join(this.cacheDir, 'security-news.json');
    this.cacheDuration = 30 * 60 * 1000; // 30 minutes
    
    // RSS/API Sources
    this.sources = [
      { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', type: 'rss', category: 'news' },
      { name: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/', type: 'rss', category: 'news' },
      { name: 'Bleeping Computer', url: 'https://www.bleepingcomputer.com/feed/', type: 'rss', category: 'news' },
      { name: 'Threatpost', url: 'https://threatpost.com/feed/', type: 'rss', category: 'news' },
      { name: 'Security Week', url: 'https://www.securityweek.com/feed/', type: 'rss', category: 'news' }
    ];
    
    if (!fs.existsSync(this.cacheDir)) {
      fs.mkdirSync(this.cacheDir, { recursive: true });
    }
  }

  fetchUrl(url, timeout = 10000) {
    return new Promise((resolve, reject) => {
      const protocol = url.startsWith('https') ? https : http;
      const req = protocol.get(url, {
        headers: { 'User-Agent': 'Anti-Hacker/5.3.0', 'Accept': '*/*' },
        timeout: timeout
      }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          return this.fetchUrl(res.headers.location, timeout).then(resolve).catch(reject);
        }
        if (res.statusCode !== 200) { reject(new Error('HTTP ' + res.statusCode)); return; }
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => resolve(data));
      });
      req.on('error', reject);
      req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
    });
  }

  parseRSS(xml, sourceName) {
    const items = [];
    try {
      const itemRegex = /<item>([\s\S]*?)<\/item>/gi;
      let match;
      while ((match = itemRegex.exec(xml)) !== null) {
        const itemXml = match[1];
        const title = this.extractTag(itemXml, 'title');
        const link = this.extractTag(itemXml, 'link');
        const description = this.extractTag(itemXml, 'description');
        const pubDate = this.extractTag(itemXml, 'pubDate');
        if (title) {
          items.push({
            title: this.cleanHtml(title),
            link: link || '',
            description: this.cleanHtml(description || '').substring(0, 300),
            pubDate: pubDate ? new Date(pubDate).toISOString() : new Date().toISOString(),
            source: sourceName
          });
        }
      }
    } catch (e) { console.error('RSS parse error:', e.message); }
    return items.slice(0, 10);
  }

  extractTag(xml, tagName) {
    const regex = new RegExp('<' + tagName + '[^>]*><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/' + tagName + '>|<' + tagName + '[^>]*>([\\s\\S]*?)<\\/' + tagName + '>', 'i');
    const match = xml.match(regex);
    return match ? (match[1] || match[2] || '').trim() : '';
  }

  cleanHtml(html) {
    if (!html) return '';
    return html.replace(/<[^>]*>/g, '').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/\s+/g, ' ').trim();
  }

  async fetchSource(source) {
    try {
      const data = await this.fetchUrl(source.url);
      return this.parseRSS(data, source.name);
    } catch (e) {
      console.error('Fetch ' + source.name + ' failed:', e.message);
      return [];
    }
  }

  async fetchAllNews(forceRefresh = false) {
    if (!forceRefresh && this.isCacheValid()) {
      return this.loadCache();
    }
    
    console.log('Fetching security news...');
    const allNews = { lastUpdated: new Date().toISOString(), sources: {}, articles: [], summary: {} };
    
    const results = await Promise.allSettled(this.sources.map(s => this.fetchSource(s)));
    
    results.forEach((result, i) => {
      const source = this.sources[i];
      if (result.status === 'fulfilled' && result.value.length > 0) {
        allNews.sources[source.name] = { status: 'ok', count: result.value.length };
        allNews.articles.push(...result.value);
      } else {
        allNews.sources[source.name] = { status: 'error' };
      }
    });
    
    allNews.articles.sort((a, b) => new Date(b.pubDate) - new Date(a.pubDate));
    allNews.summary = {
      totalArticles: allNews.articles.length,
      sourcesOnline: Object.values(allNews.sources).filter(s => s.status === 'ok').length,
      sourcesTotal: this.sources.length
    };
    
    this.saveCache(allNews);
    return allNews;
  }

  async getHeadlines(limit = 10) {
    const news = await this.fetchAllNews();
    return {
      lastUpdated: news.lastUpdated,
      headlines: news.articles.slice(0, limit).map(a => ({ title: a.title, source: a.source, date: a.pubDate, link: a.link })),
      summary: news.summary
    };
  }

  async getCriticalAlerts() {
    const news = await this.fetchAllNews();
    const keywords = ['zero-day', '0-day', 'critical', 'exploit', 'ransomware', 'breach', 'attack', 'vulnerability', 'emergency'];
    const critical = news.articles.filter(a => {
      const text = (a.title + ' ' + a.description).toLowerCase();
      return keywords.some(kw => text.includes(kw));
    });
    return { lastUpdated: news.lastUpdated, criticalNews: critical.slice(0, 10), alertCount: critical.length };
  }

  async searchNews(keyword) {
    const news = await this.fetchAllNews();
    const kw = keyword.toLowerCase();
    const matching = news.articles.filter(a => (a.title + ' ' + a.description).toLowerCase().includes(kw));
    return { keyword, articles: matching, totalResults: matching.length };
  }

  isCacheValid() {
    try {
      if (!fs.existsSync(this.cacheFile)) return false;
      const age = Date.now() - fs.statSync(this.cacheFile).mtimeMs;
      return age < this.cacheDuration;
    } catch { return false; }
  }

  loadCache() {
    try { return JSON.parse(fs.readFileSync(this.cacheFile, 'utf8')); } catch { return null; }
  }

  saveCache(data) {
    try { fs.writeFileSync(this.cacheFile, JSON.stringify(data, null, 2)); } catch (e) { console.error('Cache save error:', e.message); }
  }
}

module.exports = SecurityNewsFeed;
