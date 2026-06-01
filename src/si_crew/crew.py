import os
from crewai import Agent, Crew, Process, Task, LLM
from crewai.project import CrewBase, agent, crew, task
from crewai.agents.agent_builder.base_agent import BaseAgent

@CrewBase
class SiCrew():
    """SiCrew crew for Phishing Detection"""

    agents: list[BaseAgent]
    tasks: list[Task]

    @agent
    def phishing_analyst(self) -> Agent:
        return Agent(
            config=self.agents_config['phishing_analyst'], 
            llm=LLM(
                model=os.getenv("MODEL", "gpt-4o"),
                api_key=os.getenv("OPENAI_API_KEY")
            ),
            verbose=True
        )

    @task
    def phishing_analysis_task(self) -> Task:
        return Task(
            config=self.tasks_config['phishing_analysis_task'], 
        )

    @crew
    def crew(self) -> Crew:
        """Creates the SiCrew crew"""
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True,
        )
